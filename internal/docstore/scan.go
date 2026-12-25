package docstore

import (
	"runtime"
	"sync"
)

// scanInFlightRawByteBudget bounds the summed per-record size caps of
// records being decoded concurrently at startup. Envelope validation
// makes several generic copies of a record, so the raw budget is kept
// small (16 MiB): at the per-kind caps that is 2 manifests (8 MiB), 4
// jobs (4 MiB), 8 grants (2 MiB) or 32+ small records in flight, instead
// of 32 workers each holding a maximum-size record plus validation
// scratch -- an OOM vector on the Pi-class deployment. Directory
// listings pass a nominal item size: their retained entries are bounded
// separately by the MaxStartupRecords enumeration counter.
const scanInFlightRawByteBudget = 16 << 20

// parallelScan processes files concurrently (startup scan of 10k
// artifacts must stay within the VM acceptance budget; envelope
// CRC+schema validation is CPU-bound) while preserving input order for
// deterministic quarantine/warnings. A fixed worker pool (not a
// goroutine per file) keeps transient memory bounded: each worker holds
// one record (<= maxItemBytes) plus validation scratch, and the worker
// count is reduced for large-record kinds per the in-flight budget
// above. maxItemBytes <= 0 means the item is small/streaming.
func parallelScan[T any](files []scannedFile, maxItemBytes int64, fn func(scannedFile) (T, error)) ([]T, []error) {
	results := make([]T, len(files))
	errs := make([]error, len(files))
	if len(files) == 0 {
		return results, errs
	}
	workers := 4 * runtime.GOMAXPROCS(0)
	if workers > 32 {
		workers = 32
	}
	if maxItemBytes > 0 {
		byBudget := int(scanInFlightRawByteBudget / maxItemBytes)
		if byBudget < 1 {
			byBudget = 1
		}
		if workers > byBudget {
			workers = byBudget
		}
	}
	if workers > len(files) {
		workers = len(files)
	}
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i], errs[i] = fn(files[i])
			}
		}()
	}
	for i := range files {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results, errs
}
