"""Computational metrics: wall-clock timing, resident memory, serialized size."""
import os
import pickle
import statistics
import time

import psutil


def median_time(fn, repeats=5):
    """Median wall-clock seconds of fn() over `repeats` calls, plus the last result."""
    times, result = [], None
    for _ in range(repeats):
        t0 = time.perf_counter()
        result = fn()
        times.append(time.perf_counter() - t0)
    return statistics.median(times), result


def rss_mb():
    """Resident set size of this process in MB (approximate memory indicator)."""
    return psutil.Process(os.getpid()).memory_info().rss / 1e6


def model_size_kb(obj):
    """Size of the pickled object in KB."""
    return len(pickle.dumps(obj)) / 1024


def ms_per_1000(seconds, n_rows):
    """Convert a batch time in seconds to milliseconds per 1000 rows."""
    return seconds / n_rows * 1000.0 * 1000.0