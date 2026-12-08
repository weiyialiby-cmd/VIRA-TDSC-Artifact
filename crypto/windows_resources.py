"""Windows PSAPI counters in bytes; system commit and per-process WorkingSet remain distinct.

Definitions: Microsoft PROCESS_MEMORY_COUNTERS_EX and PERFORMANCE_INFORMATION.
No third-party modules, memory policy changes or unrelated process termination.
"""
import ctypes, os, time
from ctypes import wintypes
SIZE=ctypes.c_size_t; DWORD=wintypes.DWORD
class ProcessMemoryCounters(ctypes.Structure):
    """Native PROCESS_MEMORY_COUNTERS_EX including the private commit charge."""
    _fields_=[('cb',DWORD),('PageFaultCount',DWORD)]+[(name,SIZE) for name in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage','PrivateUsage')]
class PerformanceInformation(ctypes.Structure):
    """Native PERFORMANCE_INFORMATION; page counts are converted using PageSize."""
    _fields_=[('cb',DWORD)]+[(name,SIZE) for name in ('CommitTotal','CommitLimit','CommitPeak','PhysicalTotal','PhysicalAvailable','SystemCache','KernelTotal','KernelPaged','KernelNonpaged','PageSize')]+[(name,DWORD) for name in ('HandleCount','ProcessCount','ThreadCount')]
KERNEL=ctypes.WinDLL('kernel32',use_last_error=True);PSAPI=ctypes.WinDLL('psapi',use_last_error=True)
KERNEL.OpenProcess.argtypes=[DWORD,wintypes.BOOL,DWORD];KERNEL.OpenProcess.restype=wintypes.HANDLE
KERNEL.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(DWORD)]
KERNEL.CloseHandle.argtypes=[wintypes.HANDLE];KERNEL.GetProcessHandleCount.argtypes=[wintypes.HANDLE,ctypes.POINTER(DWORD)]
PSAPI.GetProcessMemoryInfo.argtypes=[wintypes.HANDLE,ctypes.POINTER(ProcessMemoryCounters),DWORD]
PSAPI.GetPerformanceInfo.argtypes=[ctypes.POINTER(PerformanceInformation),DWORD]
def process_resources(pid):
    """Read resident/private bytes, handles and explicit exit code; queryable process objects may have exited."""
    row={'pid':pid,'available':False,'is_running':False,'exit_code':None,'working_set_bytes':None,'private_usage_bytes':None,'handle_count':None}
    handle=KERNEL.OpenProcess(0x0400|0x0010,False,pid)
    if not handle:return {**row,'winerror':ctypes.get_last_error()}
    try:
        counters=ProcessMemoryCounters();counters.cb=ctypes.sizeof(counters);handles=DWORD();exit_code=DWORD()
        if not KERNEL.GetExitCodeProcess(handle,ctypes.byref(exit_code)):raise ctypes.WinError(ctypes.get_last_error())
        if not PSAPI.GetProcessMemoryInfo(handle,ctypes.byref(counters),counters.cb):return {**row,'winerror':ctypes.get_last_error()}
        if not KERNEL.GetProcessHandleCount(handle,ctypes.byref(handles)):raise ctypes.WinError(ctypes.get_last_error())
        return {**row,'available':True,'is_running':exit_code.value==259,'exit_code':int(exit_code.value),'working_set_bytes':int(counters.WorkingSetSize),'private_usage_bytes':int(counters.PrivateUsage),'handle_count':int(handles.value)}
    finally:KERNEL.CloseHandle(handle)
def system_resources():
    """Return actual system physical availability, commit totals/limit and process/handle counts."""
    counters=PerformanceInformation();counters.cb=ctypes.sizeof(counters)
    if not PSAPI.GetPerformanceInfo(ctypes.byref(counters),counters.cb):raise ctypes.WinError(ctypes.get_last_error())
    page=int(counters.PageSize)
    return {'physical_total_bytes':int(counters.PhysicalTotal)*page,'physical_available_bytes':int(counters.PhysicalAvailable)*page,'commit_total_bytes':int(counters.CommitTotal)*page,'commit_limit_bytes':int(counters.CommitLimit)*page,'commit_peak_bytes':int(counters.CommitPeak)*page,'process_count':int(counters.ProcessCount),'handle_count':int(counters.HandleCount),'thread_count':int(counters.ThreadCount)}
def resource_snapshot(pids):
    """Sample known study processes and system counters without enumerating or controlling unrelated PIDs."""
    processes=[process_resources(pid) for pid in pids]
    return {'ns':time.perf_counter_ns(),'system':system_resources(),'processes':processes,'tree_working_set_bytes':sum(p['working_set_bytes'] or 0 for p in processes),'tree_private_usage_bytes':sum(p['private_usage_bytes'] or 0 for p in processes)}
def resource_stop_reason(system,limits,additional_private_bytes=0):
    """Return an explicit stop reason before reserves are consumed, or None when both reserves hold."""
    headroom=system['commit_limit_bytes']-system['commit_total_bytes']
    if headroom < limits['minimum_commit_headroom_bytes']+additional_private_bytes:return 'system_commit_headroom_below_reserve'
    if system['physical_available_bytes'] < limits['minimum_available_physical_bytes']+additional_private_bytes:return 'physical_available_below_reserve'
    return None
