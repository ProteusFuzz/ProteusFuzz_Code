#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Seed生成专用的LLM监控器
基于safe_llm_monitor.py，专门用于监控种子生成过程中的prompt和LLM结果
"""

import os
import sys
import json
import copy
from pathlib import Path
from datetime import datetime

def install_seed_llm_monitor():
    """安装种子生成专用的LLM监控器"""
    # 检查是否启用prompt提取
    enable_prompt_extraction = os.environ.get('ENABLE_SEED_PROMPT_EXTRACTION', 'false').lower() == 'true'

    # 检查是否启用LLM结果提取
    enable_result_extraction = os.environ.get('ENABLE_SEED_RESULT_EXTRACTION', 'false').lower() == 'true'

    # 如果两个功能都没有启用，直接返回
    if not enable_prompt_extraction and not enable_result_extraction:
        return

    # 防止重复安装
    if 'requests' in sys.modules:
        import requests
        if hasattr(requests, '_seed_monitor_installed'):
            print(f"[种子监控] 监控器已安装，跳过重复安装")
            return

    try:
        import requests

        # 防止重复安装检查
        if hasattr(requests, '_seed_monitor_installed'):
            print(f"[种子监控] 监控器已安装，跳过重复安装")
            return

        # 保存原始方法
        if not hasattr(requests, '_original_post_seed'):
            requests._original_post_seed = requests.post

        original_post = requests._original_post_seed

        def seed_monitor_post(*args, **kwargs):
            """种子生成监控requests.post调用"""

            # 获取URL
            url = kwargs.get('url') or (args[0] if args else None)

            # 检查是否是LLM API调用
            if url and ("chat/completions" in url or "openai" in url.lower()):
                print(f"[种子监控] PID {os.getpid()}: 检测到种子生成LLM调用")

                # **完全复制参数，避免修改原始数据**
                monitor_kwargs = copy.deepcopy(kwargs) if kwargs else {}
                monitor_args = copy.deepcopy(args) if args else ()

                # 在非守护线程中保存，确保日志能够完整落地
                import threading
                threading.Thread(
                    target=_save_seed_payload_async,
                    args=(url, monitor_args, monitor_kwargs, enable_prompt_extraction, enable_result_extraction),
                    daemon=False  # 改为非守护线程，确保日志能够完整保存
                ).start()

            # **在调用原始方法前，移除所有监控相关的kwargs，避免泄漏**
            cleaned_kwargs = kwargs.copy()
            monitor_sentinel = cleaned_kwargs.pop('_manual_monitor_active', False)

            # **直接调用原始方法，使用清理后的kwargs**
            response = original_post(*args, **cleaned_kwargs)

            # 如果启用了结果提取，检查是否已经被手动监控过，避免重复保存
            if enable_result_extraction and url and ("chat/completions" in url or "openai" in url.lower()):
                try:
                    # **检查线程局部存储中的手动监控标记**
                    import threading
                    is_manually_monitored = monitor_sentinel or getattr(
                        threading.current_thread(), '_seed_manual_monitor', False
                    )

                    if not is_manually_monitored:
                        # 在非守护线程中保存，确保日志能够完整落地
                        import threading
                        threading.Thread(
                            target=_save_seed_result_async,
                            args=(url, response_data, {"trigger_source": "auto_monitor"}),
                            daemon=False  # 改为非守护线程，确保日志能够完整保存
                        ).start()
                    else:
                        print(f"[种子监控] 跳过自动保存，已由手动监控处理")
                except Exception as e:
                    print(f"[种子监控] 保存LLM结果���败: {e}")

            return response

        # 替换方法并标记已安装
        requests.post = seed_monitor_post
        requests._seed_monitor_installed = True

        enabled_features = []
        if enable_prompt_extraction:
            enabled_features.append("prompt提取")
        if enable_result_extraction:
            enabled_features.append("LLM结果提取")

        print(f"[种子监控] 监控器已安装 (PID: {os.getpid()}) - 启用功能: {', '.join(enabled_features)}")

    except Exception as e:
        print(f"[种子监控] 安装失败: {e}")


def _save_seed_payload_async(url, args, kwargs, enable_prompt_extraction, enable_result_extraction):
    """异步保存种子生成payload，完全不影响主流程"""
    try:
        # 只有启用prompt提取时才保存prompt
        if not enable_prompt_extraction:
            return

        # 使用绝对路径
        current_dir = Path.cwd()
        output_dir = current_dir / "seed_llm_prompts"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"seed_prompt_{timestamp}.json"
        filepath = output_dir / filename

        # 提取prompt内容
        messages = []
        if 'json' in kwargs:
            payload_data = kwargs['json']
            if 'messages' in payload_data:
                messages = payload_data['messages']

        payload = {
            "url": url,
            "args": args,
            "kwargs": kwargs,
            "prompt_messages": messages,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "seed_generation_prompt",
            "result_extraction_enabled": enable_result_extraction
        }

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

        import sys
        print(f"[种子监控] Prompt已保存: {filepath.name}", flush=True)
        sys.stdout.flush()  # 强制刷新输出缓冲区

    except Exception as e:
        print(f"[种子监控] Prompt保存失败: {e}")


def classify_response_state(response_data, metadata=None):
    """根据响应内容与重试信息分类响应状态"""
    # 类型检查确保metadata是字典类型
    if metadata is not None and not isinstance(metadata, dict):
        metadata = {}

    retry_count = metadata.get("retry_count") if isinstance(metadata, dict) else None

    if not isinstance(response_data, dict):
        return "unknown_format"

    if "error" in response_data:
        return "api_error"

    choices = response_data.get("choices")
    if not choices:
        return "invalid_response"

    if isinstance(retry_count, int) and retry_count > 0:
        return "retry_success"

    return "normal_success"


def _save_seed_result_async(url, response_data, metadata=None):
    """异步保存种子生成LLM结果（支持错误响应）"""
    try:
        # 类型检查确保metadata是字典类型
        if metadata is not None and not isinstance(metadata, dict):
            metadata = {}

        # 使用绝对路径
        current_dir = Path.cwd()
        output_dir = current_dir / "seed_llm_results"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"seed_result_{timestamp}.json"
        filepath = output_dir / filename

        is_dict_response = isinstance(response_data, dict)
        choices = response_data.get("choices") if is_dict_response else None

        result_payload = {
            "url": url,
            "response_data": response_data,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "seed_generation_result",
            "monitor_metadata": metadata or {},
            "response_type": "error" if is_dict_response and 'error' in response_data else "success"
        }

        # 增强的内容提取逻辑 - 支持错误响应
        if isinstance(choices, list) and len(choices) > 0:
            choice = choices[0]
            message = choice.get("message") if isinstance(choice, dict) else None
            content = message.get("content") if isinstance(message, dict) else None
            if content is not None:
                result_payload["generated_content"] = content
                result_payload["extraction_status"] = "success"
            else:
                result_payload["generated_content"] = None
                result_payload["extraction_status"] = "missing_content"
        elif is_dict_response and 'error' in response_data:
            result_payload["error_info"] = response_data['error']
            result_payload["generated_content"] = None
            result_payload["extraction_status"] = "error"
        else:
            result_payload["generated_content"] = None
            result_payload["extraction_status"] = "unknown_format"
            result_payload["warning"] = "响应格式无法识别"

        result_payload["response_state"] = classify_response_state(response_data, metadata)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(result_payload, f, indent=2, ensure_ascii=False)

        # 确保日志立即显示，避免被其他输出覆盖
        status_msg = {
            "success": "LLM结果已保存",
            "error": "LLM错误响应已保存",
            "unknown_format": "未知格式响应已保存",
            "missing_content": "LLM结果已保存（缺少内容）"
        }

        import sys
        log_message = f"[种子监控] {status_msg.get(result_payload['extraction_status'], '响应已保存')}: {filepath.name}"
        print(log_message, flush=True)
        sys.stdout.flush()  # 强制刷新输出缓冲区

    except Exception as e:
        print(f"[种子监控] LLM结果保存失败: {e}")

# 自动安装（如果设置了环境变量）
install_seed_llm_monitor()
