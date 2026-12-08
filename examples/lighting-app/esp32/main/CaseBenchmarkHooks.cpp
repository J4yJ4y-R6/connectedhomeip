// CASE + PASE handshake benchmark instrumentation for the accessory (responder)
// side. Bracket the responder's handshake (CASE Sigma1-3, PASE PBKDFParamRequest
// ..Pake3) with the same GPIO DONE/BUSY signaling and MEASURE_* serial protocol
// used by measure-esp's raw-crypto benchmarks, so measure/measure.py and
// measure-analysis can be reused unchanged. Each handshake is its own DONE
// window, tagged algorithm=MATTER_CASE / MATTER_PASE. Compiles to an empty
// translation unit unless CHIP_CASE_BENCHMARK is set (see
// matter/examples/lighting-app/esp32/CMakeLists.txt).
#if CHIP_CASE_BENCHMARK

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_heap_caps.h"
#include "esp_system.h"
#include "esp_timer.h"

#include "driver/uart.h"
#include <platform/ConfigurationManager.h>

#include "measure_trigger.h"

// Generous headroom over the lighting-app's actual task count; verified at
// runtime via uxArraySize (logged in MEASURE_CPU's task_count field).
#define CASE_BENCHMARK_MAX_TASKS 24

#ifndef CHIP_PQC_KYBER_K
#define CHIP_PQC_KYBER_K 2
#endif
#ifndef CHIP_PQC_DILITHIUM_MODE
#define CHIP_PQC_DILITHIUM_MODE 2
#endif
// ML-KEM-512/768/1024 for K=2/3/4; ML-DSA-44/65/87 for mode 2/3/5.
#define BENCH_MLKEM_2 512
#define BENCH_MLKEM_3 768
#define BENCH_MLKEM_4 1024
#define BENCH_MLDSA_2 44
#define BENCH_MLDSA_3 65
#define BENCH_MLDSA_5 87
#define BENCH_CAT_(a, b) a##b
#define BENCH_CAT(a, b) BENCH_CAT_(a, b)
#define BENCH_STR_(x) #x
#define BENCH_STR(x) BENCH_STR_(x)
#define BENCH_MLKEM_LEVEL BENCH_CAT(BENCH_MLKEM_, CHIP_PQC_KYBER_K)
#define BENCH_MLDSA_LEVEL BENCH_CAT(BENCH_MLDSA_, CHIP_PQC_DILITHIUM_MODE)
#define BENCH_MLKEM_NAME "PQC-MLKEM" BENCH_STR(BENCH_MLKEM_LEVEL)
#define BENCH_MLDSA_NAME "-MLDSA" BENCH_STR(BENCH_MLDSA_LEVEL)

namespace {

bool sActive; // BenchStart seen, BenchEnd not yet
const char * sAlgorithm = "";
int64_t sStartUs;
size_t sHeapFreeBefore;
// Heap-allocated per run: a static array costs ~860 B of .dram0.bss, and the
// ESP32 lighting-app is within ~30 B of the static DRAM limit.
TaskStatus_t * sTasksBefore;
UBaseType_t sTaskCountBefore;

// Message markers (rx_* / tx_*) relative to BenchStart, printed as MEASURE_MARKS.
// Heap-allocated per run for the same DRAM reason as sTasksBefore.
#define BENCH_MAX_MARKS 8
struct BenchMark
{
    const char * label; // string literal
    int32_t us;
};
BenchMark * sMarks;
size_t sMarkCount;

bool IsIdleTask(const char * name)
{
    return strncmp(name, "IDLE", 4) == 0;
}

void BenchStart(const char * algorithm)
{
    measure_done_busy();
    sActive    = true;
    sAlgorithm = algorithm;

    // A previous handshake that aborted before its end hook leaves this set.
    free(sTasksBefore);
    free(sMarks);
    // Allocate before the heap snapshot so it cancels out of before/after.
    sTasksBefore = static_cast<TaskStatus_t *>(malloc(sizeof(TaskStatus_t) * CASE_BENCHMARK_MAX_TASKS));
    sTaskCountBefore = 0;
    sMarks     = static_cast<BenchMark *>(malloc(sizeof(BenchMark) * BENCH_MAX_MARKS));
    sMarkCount = 0;

    sStartUs        = esp_timer_get_time();
    sHeapFreeBefore = esp_get_free_heap_size();

    sTaskCountBefore = 0;
    if (sTasksBefore != nullptr)
    {
        uint32_t totalRunTime;
        sTaskCountBefore = uxTaskGetSystemState(sTasksBefore, CASE_BENCHMARK_MAX_TASKS, &totalRunTime);
    }
}

void BenchEnd(const char * algorithm, const char * parameter, int kyberK, int dilithiumMode)
{
    if (!sActive)
    {
        return; // already reported or aborted
    }
    int64_t doneUs = esp_timer_get_time();
    measure_done_complete();
    sActive = false;

    size_t heapFreeAfter   = esp_get_free_heap_size();
    size_t heapLargestFree = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    size_t heapMinFree     = esp_get_minimum_free_heap_size();
    size_t mainStackFree   = (size_t) uxTaskGetStackHighWaterMark(nullptr) * sizeof(StackType_t);

    // BenchEnd runs on the CHIP task, so this is the CHIP task's stack high-water mark
    // (the app "main" task has already exited by then, so it is not reported).
    // main_stack_free in MEASURE_RAM is kept as an alias for measure.py's CSV columns.
    size_t chipStackFree = mainStackFree;

    TaskStatus_t tasksAfter[CASE_BENCHMARK_MAX_TASKS];
    uint32_t totalRunTimeAfter;
    UBaseType_t taskCountAfter = uxTaskGetSystemState(tasksAfter, CASE_BENCHMARK_MAX_TASKS, &totalRunTimeAfter);

    uint32_t totalRuntimeDelta = 0;
    uint32_t idleRuntimeDelta  = 0;
    for (UBaseType_t i = 0; i < taskCountAfter; i++)
    {
        // Tasks created during the window (e.g. the deep-stack signing task) have no
        // "before" entry; their whole runtime belongs to the window.
        uint32_t before = 0;
        for (UBaseType_t j = 0; j < sTaskCountBefore; j++)
        {
            if (tasksAfter[i].xHandle == sTasksBefore[j].xHandle)
            {
                before = sTasksBefore[j].ulRunTimeCounter;
                break;
            }
        }
        uint32_t delta = tasksAfter[i].ulRunTimeCounter - before;
        totalRuntimeDelta += delta;
        if (IsIdleTask(tasksAfter[i].pcTaskName))
        {
            idleRuntimeDelta += delta;
        }
    }

    free(sTasksBefore);
    sTasksBefore     = nullptr;
    sTaskCountBefore = 0;

    unsigned busyPct = 0;
    if (totalRuntimeDelta > 0)
    {
        busyPct = 100 - (idleRuntimeDelta * 100 / totalRuntimeDelta);
    }

    measure_printf("MEASURE_META algorithm=%s parameter=%s k=%d dilithium_mode=%d\n", algorithm, parameter, kyberK,
                   dilithiumMode);
    measure_printf("MEASURE_TIME start_us=%lld end_us=%lld duration_us=%lld\n",
           (long long) sStartUs,
           (long long) doneUs,
           (long long) (doneUs - sStartUs));
    measure_printf("MEASURE_RAM heap_free_before=%lu heap_free_after=%lu heap_delta=%ld heap_used_after=%lu heap_largest_free=%lu heap_min_free=%lu main_stack_free=%lu\n",
           (unsigned long) sHeapFreeBefore,
           (unsigned long) heapFreeAfter,
           (long) ((long) sHeapFreeBefore - (long) heapFreeAfter),
           (unsigned long) (heap_caps_get_total_size(MALLOC_CAP_8BIT) - heapFreeAfter),
           (unsigned long) heapLargestFree,
           (unsigned long) heapMinFree,
           (unsigned long) mainStackFree);
    measure_printf("MEASURE_STACK chip_stack_free=%lu\n", (unsigned long) chipStackFree);
    char marks[160]; // one write, so the line cannot be interleaved
    int len = snprintf(marks, sizeof marks, "MEASURE_MARKS start=0");
    for (size_t i = 0; i < sMarkCount && len < (int) sizeof marks; i++)
    {
        len += snprintf(marks + len, sizeof marks - len, " %s=%ld", sMarks[i].label, (long) sMarks[i].us);
    }
    measure_printf("%s\n", marks);
    free(sMarks);
    sMarks     = nullptr;
    sMarkCount = 0;
    measure_printf("MEASURE_CPU window_us=%lld total_runtime_delta=%lu idle_runtime_delta=%lu busy_pct=%u task_count=%lu cores=%d\n",
           (long long) (doneUs - sStartUs),
           (unsigned long) totalRuntimeDelta,
           (unsigned long) idleRuntimeDelta,
           busyPct,
           (unsigned long) taskCountAfter,
           (int) portNUM_PROCESSORS);
}

// The Matter shell only reads the console UART0; the Pi is wired to the
// measure UART (UART2), so listen there for the one command measure.py sends.
void MeasureUartRxTask(void *)
{
    static const char kCmd[] = "matter device factoryreset";
    char line[64];
    size_t len = 0;
    for (;;)
    {
        uint8_t c;
        if (uart_read_bytes(static_cast<uart_port_t>(MEASURE_UART_NUM), &c, 1, portMAX_DELAY) != 1)
        {
            continue;
        }
        if (c == '\r' || c == '\n')
        {
            line[len] = '\0';
            if (strcmp(line, kCmd) == 0)
            {
                measure_printf("Performing factory reset (UART2) ...\n");
                chip::DeviceLayer::ConfigurationMgr().InitiateFactoryReset();
            }
            len = 0;
        }
        else if (len < sizeof(line) - 1)
        {
            line[len++] = static_cast<char>(c);
        }
        else
        {
            len = 0; // overlong line: drop it
        }
    }
}

} // namespace

extern "C" void MeasureStartUartRx(void)
{
    static bool sStarted;
    if (!sStarted)
    {
        sStarted = xTaskCreate(MeasureUartRxTask, "measure_rx", 2560, nullptr, 5, nullptr) == pdPASS;
    }
}

// Called right after a handshake message is received (rx_*) or right before one is
// sent (tx_*): rx->tx is computation on the ESP32, tx->rx is waiting for the peer.
extern "C" void MatterBenchmarkMark(const char * label)
{
    if (sActive && sMarks != nullptr && sMarkCount < BENCH_MAX_MARKS)
    {
        sMarks[sMarkCount++] = { label, static_cast<int32_t>(esp_timer_get_time() - sStartUs) };
    }
}

extern "C" void MatterCaseBenchmarkOnResponderSigma1Start(void)
{
    BenchStart("MATTER_CASE");
}

extern "C" void MatterCaseBenchmarkOnResponderSessionEstablished(void)
{
#if CHIP_CRYPTO_PQC_DILITHIUM
    BenchEnd("MATTER_CASE", BENCH_MLKEM_NAME BENCH_MLDSA_NAME, BENCH_MLKEM_LEVEL, BENCH_MLDSA_LEVEL);
#elif CHIP_CRYPTO_PQC
    BenchEnd("MATTER_CASE", BENCH_MLKEM_NAME, BENCH_MLKEM_LEVEL, 0);
#else
    BenchEnd("MATTER_CASE", "Classical-P256", 0, 0);
#endif
    // Start the factory-reset listener only now, so it holds no heap during the handshakes.
    MeasureStartUartRx();
}

extern "C" void MatterPaseBenchmarkOnResponderStart(void)
{
    BenchStart("MATTER_PASE");
}

extern "C" void MatterPaseBenchmarkOnResponderSessionEstablished(void)
{
    // PASE has no signatures, so there is no ML-DSA variant.
#if CHIP_CRYPTO_PQC
    BenchEnd("MATTER_PASE", BENCH_MLKEM_NAME, BENCH_MLKEM_LEVEL, 0);
#else
    BenchEnd("MATTER_PASE", "Classical-P256", 0, 0);
#endif
}

// Called from CASESession/PASESession::Clear(): if a handshake started but never reached
// its end hook, report it (otherwise failed attempts leave no trace and DONE stays busy).
extern "C" void MatterBenchmarkOnSessionClear(void)
{
    if (!sActive)
    {
        return;
    }
    sActive = false;
    free(sTasksBefore);
    sTasksBefore     = nullptr;
    sTaskCountBefore = 0;
    free(sMarks);
    sMarks     = nullptr;
    sMarkCount = 0;
    // Print before DONE drops: measure.py stops reading at the DONE edge and needs this line to reset.
    measure_printf("MEASURE_ABORT algorithm=%s duration_us=%lld\n", sAlgorithm, (long long) (esp_timer_get_time() - sStartUs));
    measure_done_complete();
    // A failed handshake must still accept measure.py's factory reset, or every later run fails too.
    MeasureStartUartRx();
}

#endif // CHIP_CASE_BENCHMARK
