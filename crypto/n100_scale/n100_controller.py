"""Controller-only checks, resumable scheduling and reporting for six guarded N100 sessions."""

import ctypes
from datetime import datetime
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import shutil
import ssl
import sys
import time
import traceback

from n100_evidence import (
    ROOT, CORE, GIB, MIB, SUITE, SCHEDULE, METHODS, LIMITS, archived_table, atomic_text,
    build_design, check_design, check_lifecycle, cost_statistics, manifest, read_json, require, save_json,
    session_files, sha256, table_row, verify_core, verify_session_folder,
)

OUTPUT = ROOT.parents[1] / "runs" / "n100_scale"
SSL_VERSION = "OpenSSL 3.5.8 25 Aug 2026"
CRYPTO_SSL = "OpenSSL 4.0.3 29 Sep 2026"
GREEN, YELLOW, RED = 10, 14, 12


def timestamp():
    """Return an unambiguous local time for log entries and the provenance record."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def ensure_no_children():
    """Block a new session if the current controller still owns any multiprocessing role."""
    active = mp.active_children()
    require(not active, f"仍有子进程运行 {[p.pid for p in active]}")


def environment(core_status):
    """Check runtime, both crypto bindings and physical/commit memory without starting a role."""
    import cryptography
    import winreg
    from cryptography.hazmat.backends.openssl.backend import backend
    from carat.protocol import protected_reports
    from r5_online import OnlineRangeProof, SUITE as native_suite
    import r5_p256
    from socket_frames import crypto_dependencies
    from windows_resources import system_resources
    require(platform.python_implementation() == "CPython" and platform.python_version() == "3.12.14"
            and sys.maxsize > 2**32 and sys.flags.optimize == 0, "需使用未禁用断言的 64 位 CPython 3.12.14")
    require(cryptography.__version__ == "50.0.2", f"cryptography 版本异常 {cryptography.__version__}")
    library = r5_p256._lib
    native_version = library.OpenSSL_version
    native_version.argtypes = [ctypes.c_int]
    native_version.restype = ctypes.c_char_p
    openssl = native_version(0).decode("ascii")
    require(ssl.OPENSSL_VERSION == openssl == SSL_VERSION and backend.openssl_version_text() == CRYPTO_SSL,
            f"OpenSSL 版本异常 {ssl.OPENSSL_VERSION} / {openssl} / {backend.openssl_version_text()}")
    require(native_suite == SUITE and crypto_dependencies().CiphertextBoundRangeProofPrototype is OnlineRangeProof
            and protected_reports.CiphertextBoundRangeProofPrototype is OnlineRangeProof, "R5 套件绑定失败")
    from measure_protected_scale import execute_measured, verify_and_summarize
    from verify_session import check_protected_session
    for function in (execute_measured, verify_and_summarize, check_protected_session, OnlineRangeProof):
        require(Path(sys.modules[function.__module__].__file__).resolve().is_relative_to(CORE), "核心模块来源异常")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        processor = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    memory = system_resources()
    disk = shutil.disk_usage(ROOT).free
    print(f"CPU  {processor}  |  {os.cpu_count()} 个逻辑处理器  |  {platform.platform()}")
    print(f"物理内存可用 {memory['physical_available_bytes']/GIB:.2f} GiB / "
          f"{memory['physical_total_bytes']/GIB:.2f} GiB  |  提交余量 "
          f"{(memory['commit_limit_bytes']-memory['commit_total_bytes'])/GIB:.2f} GiB  |  磁盘剩余 {disk/GIB:.2f} GiB")
    print(f"CPython {platform.python_version()}  {sys.executable}\ncryptography {cryptography.__version__}  "
          f"后端 {backend.openssl_version_text()}\nPython ssl / R5  {openssl}  {library._name}")
    print(f"{native_suite}  |  Paillier 2048  |  Ed25519  |  R5 验证线程 4")
    print("硬保护  物理 1 GiB  |  提交 3 GiB  |  启动预留 64 MiB  |  工作集 6 GiB  |  私有 5 GiB  |  250 ms  |  900 s")
    return dict(time=timestamp(), pid=os.getpid(), parent_pid=os.getppid(), argv=sys.orig_argv,
                cwd=str(Path.cwd()), python=platform.python_version(), python_executable=sys.executable,
                cryptography=cryptography.__version__, openssl=ssl.OPENSSL_VERSION, r5_openssl=openssl,
                r5_dll=library._name, cryptography_openssl=backend.openssl_version_text(),
                processor=processor, logical_cpus=os.cpu_count(), os=platform.platform(), memory=memory,
                disk_free_bytes=disk, suite=native_suite, verifier_threads=4, core=core_status,
                resource_limits=LIMITS, sample_period_ms=250, timeout_seconds=900,
                controller_sha256={name: sha256(ROOT / name) for name in (
                    "run_n100_scale.py", "n100_controller.py", "n100_evidence.py")})


def preflight(bind_suite, checks=None):
    """Check frozen inputs and all six designs. Optional previews go outside native session folders."""
    core_status = verify_core()
    print(f"核心 SHA-256  {core_status['files']} 个文件与冻结清单一致")
    bind_suite()
    profile = environment(core_status)
    baseline = archived_table()
    designs = {}
    for label, method, rep in SCHEDULE:
        design = build_design(method, rep)
        check_design(design, method, rep)
        if checks is not None:
            path = checks / label / "design.json"
            save_json(path, design)
            check_design(read_json(path), method, rep)
        designs[label] = design
        print(f"  {label}  已核对 6 × 100 个输入、参考值与 nonce  |  内部策略 {method}")
    ensure_no_children()
    print("6 份方案核对通过，历史 12 次会话统计与 Table 7 的 4 行一致。")
    return profile, designs, baseline


def confirm_start(available, highlight, ask=input, sleep=time.sleep):
    """Count down with adequate physical memory, otherwise require a deliberate affirmative answer."""
    if available < 6 * GIB:
        highlight(f"警告  当前仅有 {available/GIB:.2f} GiB 可用物理内存，低于 6.0 GiB 建议值。", YELLOW)
        highlight("建议关闭其他应用后重新打开。继续运行时原生资源保护仍然有效。", YELLOW)
        try:
            answer = ask("仍要启动 100 人完整密码会话吗？[y/N] ").strip().casefold()
        except EOFError:
            answer = ""
        print("用户确认继续。" if answer in ("y", "yes") else "已取消，未启动新会话。")
        return answer in ("y", "yes")
    highlight(f"可用物理内存 {available/GIB:.2f} GiB，达到 6.0 GiB 建议值。按 Ctrl+C 可取消。", GREEN)
    for seconds in range(5, 0, -1):
        print(f"{seconds} 秒后启动……")
        sleep(1)
    return True


def attempts(output, label):
    """List previous attempts newest first, without moving or deleting earlier evidence."""
    return sorted((output / "retries").glob("*/" + label), reverse=True) + [output / label]


def resume_scan(output, designs, verify):
    """Select a session for reuse only after checking its current raw evidence and design."""
    completed = {}
    for label, design in designs.items():
        for folder in attempts(output, label):
            if not folder.is_dir():
                continue
            if not (folder / "session.json").is_file():
                print(f"保留未完成目录 {folder.relative_to(output)}")
                continue
            try:
                verify(folder, design)
            except (OSError, ValueError, KeyError, IndexError, TypeError, StopIteration, AssertionError) as exc:
                print(f"保留未通过复核的目录 {folder.relative_to(output)}  |  {type(exc).__name__} {exc}")
                continue
            completed[label] = folder
            print(f"已重新核验并跳过 {label}  |  {folder.relative_to(output)}")
            break
    return completed


def failure_details(folder):
    """Get the failure-time snapshot and readiness count, falling back to flushed startup records."""
    session = {}
    if folder is not None and (folder / "session.json").is_file():
        try:
            session = read_json(folder / "session.json")
        except (ValueError, OSError):
            pass
    ready = {r["role"] for r in session.get("readiness", []) if r["role"].startswith("worker_")}
    snapshot = session.get("failure_resources")
    errors = list(session.get("memory_sampling_errors", []))
    if folder is not None and folder.is_dir():
        if not session:
            for path in folder.glob("worker_*_startup.jsonl"):
                try:
                    if any(json.loads(line)["stage"] == "ready" for line in path.read_text(encoding="utf-8").splitlines()):
                        ready.add(path.stem.removesuffix("_startup"))
                except (OSError, ValueError, KeyError):
                    continue
        if not snapshot and (folder / "resource_samples.jsonl").is_file():
            with (folder / "resource_samples.jsonl").open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    try:
                        snapshot = json.loads(line)
                    except ValueError:
                        continue
        errors += [r["role"] + " " + str(r["error"]) for r in session.get("roles", []) if r.get("error")][:4]
        errors += [f.name for f in folder.glob("*_startup_failure.txt")][:4]
    return len(ready), snapshot or {}, errors, session.get("remaining_role_pids", [])


def abort_report(output, label, folder, failure, highlight):
    """Record the original exception, last tree counters and the post-cleanup system snapshot."""
    from windows_resources import system_resources
    count, snapshot, errors, remaining = failure_details(folder)
    now = system_resources()
    memory = snapshot.get("system", now)
    reason = f"{type(failure).__name__}: {failure}"
    location = str(folder) if folder else "尚未创建会话目录"
    lines = ["# VIRA N100 中止诊断", "", f"- 时间 {timestamp()}", f"- 会话 {label}",
             f"- 原因 {reason}", f"- 已就绪工人 {count}/100，另计平台 P 和审计服务器 A",
             f"- 现场数据 {location}", f"- 资源采样或角色错误 {errors or '无附加信息'}",
             f"- 退出检查发现的残留角色 PID {remaining or '无'}",
             f"- {'失败时或最近采样' if snapshot else '诊断时'}可用物理内存 {memory['physical_available_bytes']/GIB:.3f} GiB，"
             f"提交余量 {(memory['commit_limit_bytes'] - memory['commit_total_bytes'])/GIB:.3f} GiB",
             f"- 诊断时可用物理内存 {now['physical_available_bytes']/GIB:.3f} GiB，"
             f"提交余量 {(now['commit_limit_bytes']-now['commit_total_bytes'])/GIB:.3f} GiB"]
    if snapshot:
        lines.append(f"- 最近进程树工作集 {snapshot['tree_working_set_bytes']/MIB:.1f} MiB，"
                     f"私有内存 {snapshot['tree_private_usage_bytes']/MIB:.1f} MiB")
    lines += ["", "后续会话已停止。原始日志保留在上述目录。重新运行原命令会先核验已有记录。", "",
              "## 内存计数器（字节）", "", "~~~json",
              json.dumps({"snapshot": memory, "current": now}, indent=2), "~~~", ""]
    highlight("\n".join(lines[:11]), RED)
    path = output / "ABORT_DIAGNOSIS.md"
    atomic_text(path, "\n".join(lines))
    print(f"诊断文件  {path}")


def execute_native(design, folder):
    """Execute the unchanged protected driver after consent. The check-only path never calls this."""
    from measure_protected_scale import execute_measured
    from socket_frames import preflight_loopback
    ensure_no_children()
    preflight_loopback()
    session = execute_measured(design, folder)
    check_lifecycle(session, design)
    ensure_no_children()


def run_pending(output, designs, completed, profile, highlight, *, execute, verify, sleep=time.sleep):
    """Run pending sessions serially, stopping on any execution, child-cleanup or verification failure."""
    ran = False
    for label, design in designs.items():
        if label in completed:
            continue
        folder = output / label
        if folder.exists():
            folder = output / "retries" / datetime.now().strftime("%Y%m%d_%H%M%S_%f") / label
            folder.parent.mkdir(parents=True, exist_ok=False)
        try:
            ensure_no_children()
            if ran:
                print("角色均已退出，等待 3 秒再继续。")
                sleep(3)
                ensure_no_children()
            print(f"\n{timestamp()}  正在运行 {label}  |  100 名工人 + P + A，6 轮，每轮 k=2")
            execute(design, folder)
            ensure_no_children()
            save_json(folder / "runner_profile.json", profile)
            print("会话已退出，正在复核独立算术、密码记录和资源采样……")
            result = verify(folder, design)
            completed[label] = folder
            ran = True
            highlight(f"{label}  核验通过  |  端到端 {result['full_session_seconds']:.3f} s  |  "
                      f"在线 {result['online_wall_seconds']:.3f} s  |  准入 600  |  审计 12", GREEN)
        except (Exception, KeyboardInterrupt) as exc:
            traceback.print_exc()
            abort_report(output, label, folder, exc, highlight)
            return False
    return True


def render_summary(table, sessions, profile):
    """Format archived and measured median costs side by side using the paper's units."""
    lines = ["# VIRA 100 人完整密码会话", "", f"汇总时间 {timestamp()}。6 个新会话均已从原始记录独立复核。",
             "每次会话含 100 名工人、平台 P 和审计服务器 A，6 轮共准入 600 份报告、审计 12 份。", "",
             "## 与 Table 7 对照", "",
             "各项取 3 次独立会话的中位数，方括号列出端到端耗时的最小值和最大值。6 人与 30 人为发布工件中的历史实测。", "",
             "| 人数 | 策略 | 端到端 [范围] s | 在线 s | 在线 s/轮 | P 准入 s | 发送 MiB | 工作集峰值 MiB | 私有峰值 MiB |",
             "|---:|:---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in table:
        lines.append(f"| {r['n']} | {r['method'][2:]} | {r['total_s']:.3f} [{r['min_s']:.3f}, {r['max_s']:.3f}] "
                     f"| {r['online_s']:.3f} | {r['avg_round_s']:.3f} | {r['admission_s']:.3f} | {r['sent_mib']:.3f} "
                     f"| {r['working_mib']:.2f} | {r['private_mib']:.2f} |")
    lines += ["", "## 100 人逐次实测", "", "| 会话目录 | 端到端 s | 在线 s | P 准入 s | 发送 MiB | 工作集 MiB | 私有 MiB | 通过的原生检查 |",
              "|:---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in sessions:
        lines.append(f"| {r['path']} | {r['full_session_seconds']:.3f} | {r['online_wall_seconds']:.3f} "
                     f"| {r['report_verification_seconds']:.3f} | {r['local_framed_send_bytes']/MIB:.3f} "
                     f"| {r['sampled_tree_peak_bytes']/MIB:.2f} | {r['sampled_tree_private_peak_bytes']/MIB:.2f} "
                     f"| {r['independent_checks']} |")
    lines += ["", "## 100 人各指标范围", "", "| 指标 | History 最小值 – 最大值 | Equal 最小值 – 最大值 |",
              "|:---|---:|---:|"]
    ranges = [cost_statistics(sessions, 100, method) for method in METHODS]
    for key, title in (("total_s", "端到端 s"), ("online_s", "在线 s"), ("avg_round_s", "在线 s/轮"),
                       ("admission_s", "P 准入 s"), ("sent_mib", "发送 MiB"),
                       ("working_mib", "工作集峰值 MiB"), ("private_mib", "私有峰值 MiB")):
        spans = [f"{r[key]['min']:.3f} – {r[key]['max']:.3f}" for r in ranges]
        lines.append(f"| {title} | {spans[0]} | {spans[1]} |")
    lines += ["", "## 测量口径", "",
              f"- {profile['processor']}，CPython {profile['python']}，cryptography {profile['cryptography']}，"
              f"R5 使用 {profile['r5_openssl']}。各次启动环境见对应目录的 runner_profile.json。",
              "- R5 P-256/Fischlin、2048 位 Paillier、Ed25519、4 个证明验证线程。History 采用 η=0.1，B-Equal 对应原生 A-Equal。",
              "- 端到端包括密钥初始化、角色启动、执行和退出。在线从首轮冻结权重到末轮更新状态，平均单轮为在线总耗时除以 6。",
              "- P 准入累计所有 REPORT_VERIFIED 耗时。通信量为全部角色实际发送的带帧字节之和，含关闭消息。1 MiB = 2²⁰ 字节。",
              "- 每 250 ms 汇总控制器和 102 个角色的工作集与私有提交量，两类峰值各自取最大。工作集可重复计算共享页。",
              "- 本轮物理预留 1 GiB，发布驱动的缺省值为 2 GiB。提交余量 3 GiB，每角色预留 64 MiB，工作集与私有上限 6/5 GiB，超时 900 s。",
              "- 密码运算由原生角色执行。离线复核涵盖 verify_session、报告摘要、锁定根、参考签名、准入事件、双端回执及原始采样。", ""]
    return "\n".join(lines)


def finalize(output, designs, completed, profile, baseline, verify):
    """Recheck all six raw sessions and publish statistics followed by a relative SHA-256 inventory."""
    ensure_no_children()
    require(list(designs) == [label for label, _, _ in SCHEDULE] and set(designs) == set(completed),
            "完整汇总需要六个不同的计划会话")
    sessions, files = [], []
    for label, design in designs.items():
        folder = completed[label]
        print(f"全量复核  {label}")
        row = verify(folder, design)
        require(row["n"] == 100 and row["method"] == design["method"], "汇总分组不符")
        sessions.append(dict(id=label, path=folder.relative_to(output).as_posix(), **row))
        files.extend(session_files(folder) + [folder / "SESSION_SHA256SUMS"])
    table = baseline + [table_row(sessions, 100, method) for method in METHODS]
    data, report = output / "n100_costs.json", output / "SUMMARY_N100.md"
    save_json(data, dict(suite=SUITE, profile=profile, table=table, scale_sessions=sessions,
                         n100_statistics={method: cost_statistics(sessions, 100, method) for method in METHODS},
                         published_baseline_sha256=sha256(CORE / "measurements" / "online_scale_costs.json")))
    atomic_text(report, render_summary(table, sessions, profile))
    atomic_text(output / "SHA256SUMS", manifest(output, files + [data, report]))
    ensure_no_children()


def run_controller(arguments, bind_suite, highlight):
    """Keep checks separate from the manual run, perform resume validation and gate all launches."""
    print(f"\n=== VIRA N100  {timestamp()}  |  {arguments or '全部六次'}  |  PID {os.getpid()} ===")
    if arguments == ["--check-only"]:
        profile, designs, _ = preflight(bind_suite, OUTPUT / "checks")
        save_json(OUTPUT / "check_only.json", dict(mode="--check-only", passed=True, profile=profile,
                  design_sha256={k: sha256(OUTPUT / "checks" / k / "design.json") for k in designs},
                  measured_sessions_started=0, active_children=[]))
        highlight("轻量自检通过。未启动任何密码会话。", GREEN)
        return 0
    require(arguments in ([], ["--pilot-only"]), "未知模式")
    try:
        profile, designs, baseline = preflight(bind_suite)
        if arguments:
            designs = dict(list(designs.items())[:1])
        completed = resume_scan(OUTPUT, designs, verify_session_folder)
        if len(completed) < len(designs):
            from windows_resources import system_resources
            if not confirm_start(system_resources()["physical_available_bytes"], highlight):
                return 2
            if not run_pending(OUTPUT, designs, completed, profile, highlight,
                               execute=execute_native, verify=verify_session_folder):
                return 1
        if arguments:
            highlight(f"首会话已通过独立核验  {completed[SCHEDULE[0][0]]}", GREEN)
        else:
            finalize(OUTPUT, designs, completed, profile, baseline, verify_session_folder)
            highlight(f"全部完成  {OUTPUT / 'SUMMARY_N100.md'}", GREEN)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        traceback.print_exc()
        abort_report(OUTPUT, "启动、断点复核或最终汇总", None, exc, highlight)
        return 1
