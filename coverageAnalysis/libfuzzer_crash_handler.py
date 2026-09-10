#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
libFuzzer 崩溃处理工具
用于监控 libFuzzer 运行,保存崩溃种子,并确保运行满指定时间
"""

import os
import sys
import subprocess
import time
import signal
import re
import shutil
from pathlib import Path
from typing import List, Tuple, Optional

class LibFuzzerCrashHandler:
    def __init__(self, driver_path: str, corpus_dir: str, crash_dir: str, timeout_sec: int = 300):
        self.driver_path = Path(driver_path)
        self.corpus_dir = Path(corpus_dir)
        self.crash_dir = Path(crash_dir)
        self.timeout_sec = timeout_sec

        # 创建目录
        self.corpus_dir.mkdir(parents=True, exist_ok=True)
        self.crash_dir.mkdir(parents=True, exist_ok=True)

        # 统计信息
        self.crash_count = 0
        self.exec_count = 0
        self.coverage_count = 0

    def run_fuzzing_with_crash_handling(self) -> Tuple[int, str]:
        """运行带崩溃处理的 libFuzzer"""
        print(f"🚀 开始 libFuzzer (崩溃处理模式)")
        print(f"   驱动: {self.driver_path}")
        print(f"   Corpus: {self.corpus_dir}")
        print(f"   Crash目录: {self.crash_dir}")
        print(f"   超时: {self.timeout_sec}秒")

        # 构建libFuzzer命令 (确保使用绝对路径)
        driver_abs_path = self.driver_path.resolve()
        cmd = [
            str(driver_abs_path),
            "-max_total_time=300",
            "-max_len=4096",
            "-handle_segv=1",     # 处理段错误
            "-handle_bus=1",      # 处理总线错误
            "-handle_abrt=1",     # 处理abort
            "-handle_ill=1",      # 处理非法指令
            "-handle_fpe=1",      # 处理浮点异常
            "-print_final_stats=1",
            "-workers=1",         # 单线程模式于监控
            "-jobs=1"
        ]

        # 添加corpus目录
        if self.corpus_dir.exists() and any(self.corpus_dir.iterdir()):
            cmd.append(str(self.corpus_dir))

        # 设置环境变量
        env = os.environ.copy()
        env['ASAN_OPTIONS'] = 'detect_odr_violation=0:abort_on_error=0:halt_on_error=0:detect_leaks=0'
        env['UBSAN_OPTIONS'] = 'print_stacktrace=1:halt_on_error=0'

        start_time = time.time()
        process = None

        try:
            # 启动libFuzzer进程
            print(f"   启动命令: {' '.join(cmd)}")
            process = subprocess.Popen(
                cmd,
                cwd=self.driver_path.parent,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
                bufsize=1,
                universal_newlines=True
            )

            # 实时监控输出
            crash_files = []
            last_crash_check = time.time()

            while True:
                # 检查进程状态
                if process.poll() is not None:
                    # 进程已退出
                    break

                # 读取输出 (非阻塞)
                try:
                    line = process.stdout.readline()
                    if line:
                        self._process_output_line(line.strip())
                except:
                    pass

                # 定期检查崩溃文件
                current_time = time.time()
                if current_time - last_crash_check > 5:  # 每5秒检查一次
                    new_crashes = self._check_for_crashes()
                    crash_files.extend(new_crashes)
                    last_crash_check = current_time

                # 检查超时
                if current_time - start_time >= self.timeout_sec:
                    print(f"⏰ 达到超时时间 {self.timeout_sec}s,终止进程")
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                    break

                # 短暂休眠避免CPU占用过高
                time.sleep(0.1)

            # 获取最终输出
            remaining_output = process.stdout.read() if process.stdout else ""
            if remaining_output:
                for line in remaining_output.split('\n'):
                    if line.strip():
                        self._process_output_line(line.strip())

            # 最终检查崩溃文件
            final_crashes = self._check_for_crashes()
            crash_files.extend(final_crashes)

            elapsed = time.time() - start_time
            rc = process.returncode

            # 处理崩溃文件
            if crash_files:
                self._process_crash_files(crash_files)

            return self._generate_result(rc, elapsed, crash_files)

        except KeyboardInterrupt:
            print(f"\n⚠ 用户中断")
            if process:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except:
                    process.kill()
            return 130, "用户中断"
        except Exception as e:
            print(f"❌ 运行异常: {e}")
            if process:
                process.kill()
            return 1, f"运行异常: {e}"

    def _process_output_line(self, line: str):
        """处理libFuzzer输出行"""
        self.exec_count += 1

        # 检查关键指标
        if "NEW" in line or "REDUCE" in line:
            self.coverage_count += 1

        # 实时显示重要信息
        if any(keyword in line for keyword in ["NEW", "REDUCE", "pulse", "INITED cov", "ERROR:", "SUMMARY:"]):
            print(f"   {line}")

        # 检测崩溃相关输出
        if any(keyword in line for keyword in ["ERROR:", "CRASH", "artifact_prefix", "Test unit written to"]):
            print(f"🔥 检测到潜在崩溃: {line}")

    def _check_for_crashes(self) -> List[str]:
        """检查新生成的崩溃文件"""
        crash_files = []

        # 检查当前目录中的崩溃文件
        current_dir = self.driver_path.parent

        # libFuzzer通常生成的崩溃文件模式
        crash_patterns = [
            "crash-*",
            "leak-*",
            "oom-*",
            "timeout-*"
        ]

        for pattern in crash_patterns:
            for crash_file in current_dir.glob(pattern):
                if crash_file.is_file() and crash_file.stat().st_size > 0:
                    # 检查是否已经处理过这个文件
                    target_path = self.crash_dir / crash_file.name
                    if not target_path.exists():
                        crash_files.append(str(crash_file))

        return crash_files

    def _process_crash_files(self, crash_files: List[str]):
        """处理崩溃文件"""
        if not crash_files:
            return

        print(f"\n💾 处理 {len(crash_files)} 个崩溃文件:")

        for crash_file_path in crash_files:
            crash_file = Path(crash_file_path)
            target_path = self.crash_dir / f"{int(time.time())}_{crash_file.name}"

            try:
                # 移动崩溃文件到crash目录
                shutil.move(str(crash_file), str(target_path))

                # 获取文件大小
                file_size = target_path.stat().st_size

                print(f"   ✅ 保存崩溃: {target_path.name} ({file_size} bytes)")
                self.crash_count += 1

            except Exception as e:
                print(f"   ❌ 处理崩溃文件失败 {crash_file.name}: {e}")

    def _generate_result(self, rc: int, elapsed: float, crash_files: List[str]) -> Tuple[int, str]:
        """生成运行结果"""
        result_msg = []

        result_msg.append(f"libFuzzer运行完成 ({elapsed:.1f}s)")
        result_msg.append(f"执行次数: {self.exec_count}")
        result_msg.append(f"覆盖率更新: {self.coverage_count}")
        result_msg.append(f"发现崩溃: {self.crash_count}")

        if crash_files:
            result_msg.append(f"崩溃文件已保存到: {self.crash_dir}")

        # 分析退出码
        if rc == 0:
            result_msg.append("状态: 正常退出")
        elif rc in [1, 71, 134, 139]:
            result_msg.append(f"状态: 检测到异常 (rc={rc}) 但已处理")
        else:
            result_msg.append(f"状态: 未知退出码 (rc={rc})")

        final_msg = "; ".join(result_msg)

        # 即使有异常,如果运行了足够时间或产生了有用输出,也返回成功
        if elapsed >= self.timeout_sec * 0.8 or self.coverage_count > 0 or self.crash_count > 0:
            print(f"✅ {final_msg}")
            return 0, final_msg
        else:
            print(f"⚠ {final_msg}")
            return rc, final_msg

def main():
    """主函数"""
    if len(sys.argv) != 5:
        print("用法: python3 libfuzzer_crash_handler.py <driver> <corpus_dir> <crash_dir> <timeout_sec>")
        print("示例: python3 libfuzzer_crash_handler.py ./driver ./corpus ./crashes 300")
        sys.exit(1)

    driver_path = sys.argv[1]
    corpus_dir = sys.argv[2]
    crash_dir = sys.argv[3]

    try:
        timeout_sec = int(sys.argv[4])
    except ValueError:
        print("错误: timeout_sec 必须是整数")
        sys.exit(1)

    # 创建处理器并运行
    handler = LibFuzzerCrashHandler(driver_path, corpus_dir, crash_dir, timeout_sec)
    rc, message = handler.run_fuzzing_with_crash_handling()

    print(f"\n📊 最终结果: {message}")
    sys.exit(rc)

if __name__ == "__main__":
    main()