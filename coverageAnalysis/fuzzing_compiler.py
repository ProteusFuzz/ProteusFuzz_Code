#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Fuzzing Compiler Module.
Handles AFL++ and gcov compilation logic.
"""

import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Optional, Tuple, List


class FuzzingCompiler:
    """Compiler helper for AFL++ and gcov."""
    
    def __init__(self, config: dict, workspace_prefix: str):
        """
        Initialize the compiler.
        
        Args:
            config: Configuration dictionary.
            workspace_prefix: Workspace prefix path.
        """
        self.config = config
        self.workspace_prefix = workspace_prefix
        self._build_dir_cache: Optional[Path] = None
    
    def normalize_path(self, path_str: str) -> str:
        """
        Convert relative paths to absolute paths.
        
        Args:
            path_str: Input path string.
            
        Returns:
            Normalized absolute path.
        """
        # If the path is already absolute (starts with workspace_prefix), return it.
        if path_str.startswith(self.workspace_prefix):
            return path_str
        
        # Check for common absolute path prefixes.
        if path_str.startswith(('/usr/', '/lib/', '/opt/', '/etc/')):
            return path_str
        
        # If it's another absolute path, return it directly.
        if path_str.startswith('/'):
            return path_str
        
        # Relative path, prepend workspace_prefix.
        if path_str.startswith('database/'):
            return os.path.join(self.workspace_prefix, path_str)
        
        # Handle other relative paths.
        return os.path.join(self.workspace_prefix, path_str)
    
    def _resolve_build_dir(self) -> Optional[Path]:
        """
        Resolve the directory containing the fuzz_driver build scripts.
        
        Returns:
            Build script directory path, or None if not found.
        """
        if self._build_dir_cache is not None:
            return self._build_dir_cache
        
        next_round = self.config.get("next_round", {})
        seed_test = next_round.get("seed_test", "")
        seed_path = next_round.get("seed_path", "")
        
        # Check whether seed_test exists and has content.
        if seed_test and Path(seed_test).exists():
            try:
                if any(Path(seed_test).iterdir()):
                    seed_dir = seed_test
                else:
                    seed_dir = seed_path
            except:
                seed_dir = seed_path
        else:
            seed_dir = seed_path
        
        if not seed_dir:
            print("❌ No valid seed path found")
            return None
        
        # Extract the project base path.
        match = re.match(r'(.*)/[^/]+$', seed_dir)
        if not match:
            print(f"❌ Failed to extract project base path from seed path: {seed_dir}")
            return None
        
        project_base = match.group(1)
        build_dir = Path(project_base) / "latest/out/fuzz_driver"
        
        if not build_dir.exists():
            print(f"❌ Build directory not found: {build_dir}")
            self._build_dir_cache = None
            return None
        
        self._build_dir_cache = build_dir
        return build_dir
    
    def find_build_script(self) -> Optional[Path]:
        """
        Find a build script.
        
        Returns:
            Build script path, or None if not found.
        """
        build_dir = self._resolve_build_dir()
        if not build_dir:
            return None
        
        primary_script = build_dir / "build_additional_synthesized_driver.sh"
        if primary_script.exists():
            print(f"✅ Found build script: {primary_script}")
            return primary_script
        
        print(f"⚠️ Default build script not found: {primary_script}")
        fallback_names = [
            "build_gcov_synthesized_driver.sh",
            "build_cov_synthesized_driver.sh",
            "build_aflpp_synthesized_driver.sh",
        ]
        for name in fallback_names:
            candidate = build_dir / name
            if candidate.exists():
                print(f"✅ Using fallback build script: {candidate}")
                return candidate
        
        print(f"❌ No usable build script found (tried: {[primary_script.name] + fallback_names})")
        return None
    
    def extract_aflpp_compile_command(self, build_script: Optional[Path] = None) -> Optional[str]:
        """
        Extract the AFL++ compile command from a build script.
        
        Args:
            build_script: Build script path.
            
        Returns:
            Compile command string, or None if not found.
        """
        try:
            # First, try to find the # aflpp section in build_additional_synthesized_driver.sh.
            if build_script and build_script.exists():
                with open(build_script, 'r') as f:
                    content = f.read()
                
                # Find the command under the # aflpp comment.
                aflpp_section = re.search(r'^# aflpp\s*\n(.+)$', content, re.MULTILINE)
                if aflpp_section:
                    compile_line = aflpp_section.group(1).strip()
                    print(f"✅ Extracted compile command from # aflpp section: {compile_line[:80]}...")
                    return compile_line
            
            # If not found, use build_aflpp_synthesized_driver.sh directly.
            if build_script:
                aflpp_script = build_script.parent / "build_aflpp_synthesized_driver.sh"
            else:
                # If build_script is not provided, try the resolved directory.
                build_dir = self._resolve_build_dir()
                if build_dir:
                    aflpp_script = build_dir / "build_aflpp_synthesized_driver.sh"
                else:
                    aflpp_script = Path(self.workspace_prefix) / "database/lcms/latest/out/fuzz_driver/build_aflpp_synthesized_driver.sh"
            
            if aflpp_script.exists():
                with open(aflpp_script, 'r') as f:
                    aflpp_content = f.read()
                
                # Find command lines starting with AFL_LLVM_USE_TRACE_PC=1.
                aflpp_commands = re.findall(r'^AFL_LLVM_USE_TRACE_PC=1\s+(.*)$', aflpp_content, re.MULTILINE)
                if aflpp_commands:
                    compile_line = aflpp_commands[0].strip()
                    print(f"✅ Extracted compile command from build_aflpp_synthesized_driver.sh: {compile_line[:80]}...")
                    return compile_line
                
                # If AFL_LLVM_USE_TRACE_PC=1 is not found, try afl-clang-fast commands.
                afl_commands = re.findall(r'^.*\s+(.*afl-clang-fast.*)$', aflpp_content, re.MULTILINE)
                if afl_commands:
                    compile_line = afl_commands[0].strip()
                    print(f"✅ Extracted afl-clang-fast command from build_aflpp_synthesized_driver.sh: {compile_line[:80]}...")
                    return compile_line
            
            print("❌ AFL++ compile command not found")
            return None
        
        except Exception as e:
            print(f"❌ Failed to extract compile command: {e}")
            return None
    
    def extract_gcov_compile_command(self, build_script: Optional[Path] = None) -> Optional[str]:
        """
        Extract the gcov compile command from a build script.
        
        Args:
            build_script: Build script path.
            
        Returns:
            Compile command string, or None if not found.
        """
        try:
            build_dir: Optional[Path] = None
            # If build_script is not provided, try to locate it first.
            if not build_script:
                build_script = self.find_build_script()
            if build_script and build_script.exists():
                build_dir = build_script.parent
            else:
                build_dir = self._resolve_build_dir()
            
            if not build_dir:
                print("❌ Build script directory not found")
                return None
            
            if build_script and build_script.exists():
                with open(build_script, 'r') as f:
                    content = f.read()
                
                # Find the command under the # gcov comment.
                gcov_section = re.search(r'^# gcov\s*\n(.+)$', content, re.MULTILINE)
                if gcov_section:
                    compile_line = gcov_section.group(1).strip()
                    print(f"✅ Extracted compile command from # gcov section: {compile_line[:80]}...")
                    return compile_line
            
            # Fallback: scan common gcov build scripts.
            fallback_scripts = []
            if build_script:
                fallback_scripts.append(build_script)
            for name in ("build_gcov_synthesized_driver.sh", "build_cov_synthesized_driver.sh"):
                candidate = build_dir / name
                if candidate.exists() and candidate not in fallback_scripts:
                    fallback_scripts.append(candidate)
            
            for gcov_script in fallback_scripts:
                try:
                    with open(gcov_script, 'r') as f:
                        gcov_content = f.read()
                except FileNotFoundError:
                    continue
                
                gcov_commands = re.findall(r'^\s*(clang\+\+|clang)\s+(.*)$', gcov_content, re.MULTILINE)
                if gcov_commands:
                    compiler, args = gcov_commands[0]
                    compile_line = f"{compiler} {args}".strip()
                    print(f"✅ Extracted compile command from {gcov_script.name}: {compile_line[:80]}...")
                    return compile_line
            
            print("❌ gcov compile command not found")
            return None
        
        except Exception as e:
            print(f"❌ Failed to extract gcov compile command: {e}")
            return None
    
    def _build_compile_command(self, compile_command: str, source_path: Path, 
                              driver_bin: Path, compiler_type: str) -> List[str]:
        """
        Build the full compile command.
        
        Args:
            compile_command: Raw compile command string.
            source_path: Source file path.
            driver_bin: Output driver path.
            compiler_type: Compiler type ('aflpp' or 'gcov').
            
        Returns:
            Compile command list.
        """
        # Parse compile command.
        parts = shlex.split(compile_command)
        if not parts:
            return []
        
        # Special handling for AFL++.
        if compiler_type == 'aflpp' and 'afl-clang-fast' in compile_command:
            # Find the start index of afl-clang-fast.
            afl_clang_idx = -1
            for i, part in enumerate(parts):
                if 'afl-clang-fast' in part:
                    afl_clang_idx = i
                    break
            
            if afl_clang_idx >= 0:
                parts = parts[afl_clang_idx:]
                
                # Replace $AFLPP_PATH.
                for i, part in enumerate(parts):
                    if '$AFLPP_PATH/afl-clang-fast' in part:
                        parts[i] = part.replace('$AFLPP_PATH/afl-clang-fast', '/root/AFLplusplus/afl-clang-fast')
                    elif '$AFLPP_PATH' in part:
                        parts[i] = part.replace('$AFLPP_PATH', '/root/AFLplusplus')
        
        compiler = parts[0]
        new_parts = [compiler]
        
        i = 1
        while i < len(parts):
            part = parts[i]
            
            # Replace original source file path.
            if 'synthesized' in part and (part.endswith('.c') or part.endswith('.cpp') or part.endswith('.cc')):
                new_parts.append(str(source_path))
                i += 1
                continue
            
            # Replace output file path.
            if part == '-o' and i + 1 < len(parts):
                new_parts.append('-o')
                new_parts.append(str(driver_bin))
                i += 2
                continue
            
            # Handle -I include paths.
            if part.startswith('-I'):
                if len(part) > 2:  # -I/path/to/include
                    include_path = part[2:]
                    normalized = self.normalize_path(include_path)
                    new_parts.append(f'-I{normalized}')
                else:  # -I /path/to/include
                    new_parts.append(part)
                    if i + 1 < len(parts):
                        i += 1
                        include_path = parts[i]
                        normalized = self.normalize_path(include_path)
                        new_parts.append(normalized)
                i += 1
                continue
            
            # Handle -L library paths.
            if part.startswith('-L'):
                if len(part) > 2:  # -L/path/to/lib
                    lib_path = part[2:]
                    normalized = self.normalize_path(lib_path)
                    new_parts.append(f'-L{normalized}')
                else:  # -L /path/to/lib
                    new_parts.append(part)
                    if i + 1 < len(parts):
                        i += 1
                        lib_path = parts[i]
                        normalized = self.normalize_path(lib_path)
                        new_parts.append(normalized)
                i += 1
                continue
            
            # Handle library file paths.
            if part.endswith(('.a', '.so')) or '.so.' in part:
                normalized = self.normalize_path(part)
                new_parts.append(normalized)
                i += 1
                continue
            
            # Pass through other arguments.
            new_parts.append(part)
            i += 1
        
        return new_parts
    
    def compile_aflpp_driver(self, source_file: str, chain_dir: str, 
                            build_script: Optional[Path] = None) -> Tuple[int, str]:
        """
        Compile source using AFL++.
        
        Args:
            source_file: Source file path.
            chain_dir: Chain directory path.
            build_script: Build script path (optional).
            
        Returns:
            (return_code, result_message_or_driver_path)
        """
        source_path = Path(source_file).resolve()
        chain_path = Path(chain_dir).resolve()
        driver_bin = chain_path / "aflpp_synthesized_driver"
        
        if not source_path.exists():
            return 1, f"Source file does not exist: {source_file}"
        
        # Find build script.
        if not build_script:
            build_script = self.find_build_script()
        
        # Extract compile command.
        compile_command = self.extract_aflpp_compile_command(build_script)
        if not compile_command:
            return 1, "AFL++ compile command not found"
        
        # Build compile command.
        new_parts = self._build_compile_command(compile_command, source_path, driver_bin, 'aflpp')
        if not new_parts:
            return 1, "Compile command is empty"
        
        # Set environment variables.
        env = os.environ.copy()
        env['AFLPP_PATH'] = "/root/AFLplusplus"
        env['AFL_LLVM_USE_TRACE_PC'] = '1'
        env['AFL_USE_ASAN'] = '1'
        
        # Run compilation.
        full_command = ' '.join(shlex.quote(p) for p in new_parts)
        print(f"🔨 AFL++ compile command: {full_command}")
        
        import time
        start_time = time.time()
        
        try:
            result = subprocess.run(
                new_parts,
                cwd=chain_path,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                timeout=120
            )
            rc, output = result.returncode, result.stdout
        except subprocess.TimeoutExpired:
            return -1, "Compile timed out (120s)"
        except Exception as e:
            return -1, f"Compile failed: {str(e)}"
        
        elapsed = time.time() - start_time
        
        if rc == 0 and driver_bin.exists():
            print(f"✅ AFL++ compile succeeded ({elapsed:.1f}s): {driver_bin}")
            return 0, str(driver_bin)
        else:
            print(f"❌ AFL++ compile failed (rc={rc}): {output}")
            return rc, f"Compile failed: {output}"
    
    def compile_gcov_driver(self, source_file: str, chain_dir: str,
                           build_script: Optional[Path] = None) -> Tuple[int, str]:
        """
        Compile source using gcov.
        
        Args:
            source_file: Source file path.
            chain_dir: Chain directory path.
            build_script: Build script path (optional).
            
        Returns:
            (return_code, result_message)
        """
        source_path = Path(source_file).resolve()
        chain_path = Path(chain_dir).resolve()
        driver_bin = chain_path / "gcov_synthesized_driver"
        
        if not source_path.exists():
            return 1, f"Source file does not exist: {source_file}"
        
        # Find build script.
        if not build_script:
            build_script = self.find_build_script()
        
        if not build_script:
            return 1, "Build script not found"
        
        # Extract compile command.
        compile_command = self.extract_gcov_compile_command(build_script)
        if not compile_command:
            return 1, "gcov compile command not found"
        
        # Build compile command.
        new_parts = self._build_compile_command(compile_command, source_path, driver_bin, 'gcov')
        if not new_parts:
            return 1, "Compile command is empty"
        
        # Run compilation.
        try:
            result = subprocess.run(
                new_parts,
                cwd=chain_path,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
                timeout=120
            )
            rc, output = result.returncode, result.stdout
        except subprocess.TimeoutExpired:
            return -1, "Compile timed out (120s)"
        except Exception as e:
            return -1, f"Compile failed: {str(e)}"
        
        if rc == 0 and driver_bin.exists():
            print("      ✅ gcov compile succeeded")
            return 0, str(driver_bin)
        else:
            print(f"      ❌ gcov compile failed: {output[:100]}")
            return rc, f"Compile failed: {output}"
