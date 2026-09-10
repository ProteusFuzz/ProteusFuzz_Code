#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全无侵入的LLM监控器
只记录，不修改请求行为
"""

import os
import sys
import json
import copy
import logging
from pathlib import Path
from datetime import datetime

# 初始化日志记录器，避免污染标准输出
logger = logging.getLogger("safe_llm_monitor")
if not logger.handlers:
    logger.setLevel(logging.INFO)

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_formatter = logging.Formatter("[安全监控] %(asctime)s - %(message)s", "%Y-%m-%d %H:%M:%S")
    stream_handler.setFormatter(stream_formatter)
    logger.addHandler(stream_handler)

    log_file_path = os.environ.get("SAFE_LLM_MONITOR_LOG_FILE")
    if log_file_path:
        file_handler = logging.FileHandler(log_file_path)
        file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(file_handler)

logger.propagate = False

def install_safe_llm_monitor():
    """安装安全的LLM监控器"""
    # 检查是否启用prompt提取
    enable_prompt_extraction = os.environ.get('ENABLE_HARNESS_PROMPT_EXTRACTION', 'false').lower() == 'true'

    # 检查是否启用LLM结果提取
    enable_result_extraction = os.environ.get('ENABLE_HARNESS_RESULT_EXTRACTION', 'false').lower() == 'true'

    # 向后兼容：如果设置了原来的环境变量，默认启用prompt提取
    if os.environ.get('ENABLE_LLM_MONITORING') == 'true':
        enable_prompt_extraction = True

    # 如果两个功能都没有启用，直接返回
    if not enable_prompt_extraction and not enable_result_extraction:
        return

    # 防止重复安装
    if 'requests' in sys.modules:
        import requests
        if hasattr(requests, '_safe_monitor_installed'):
            logger.info("监控器已安装，跳过重复安装")
            return

    try:
        import requests

        # 防止重复安装检查
        if hasattr(requests, '_safe_monitor_installed'):
            logger.info("监控器已安装，跳过重复安装")
            return

        # 保存原始方法
        if not hasattr(requests, '_original_post_safe'):
            requests._original_post_safe = requests.post

        original_post = requests._original_post_safe

        def safe_monitor_post(*args, **kwargs):
            """安全的监控requests.post调用 - 只记录，不干扰"""

            # 获取URL
            url = kwargs.get('url') or (args[0] if args else None)

            # 检查是否是LLM API调用
            if url and ("chat/completions" in url or "openai" in url.lower()):
                logger.info("PID %s: 检测到LLM调用", os.getpid())

                # **完全复制参数，避免修改原始数据**
                monitor_kwargs = copy.deepcopy(kwargs) if kwargs else {}
                monitor_args = copy.deepcopy(args) if args else ()

                # 在后台线程中保存prompt（如果启用）
                if enable_prompt_extraction:
                    import threading
                    threading.Thread(
                        target=_save_payload_async,
                        args=(url, monitor_args, monitor_kwargs),
                        daemon=True
                    ).start()

            # **直接调用原始方法，不做任何修改**
            response = original_post(*args, **kwargs)

            # 保存LLM结果（如果启用）
            if enable_result_extraction and url and ("chat/completions" in url or "openai" in url.lower()):
                try:
                    # 尝试获取响应数据
                    if hasattr(response, 'json'):
                        response_data = response.json()
                        import threading
                        threading.Thread(
                            target=_save_result_async,
                            args=(url, response_data),
                            daemon=True
                        ).start()
                except Exception as e:
                    logger.error("保存LLM结果失败: %s", e)

            return response

        # 替换方法并标记已安装
        requests.post = safe_monitor_post
        requests._safe_monitor_installed = True

        enabled_features = []
        if enable_prompt_extraction:
            enabled_features.append("prompt提取")
        if enable_result_extraction:
            enabled_features.append("LLM结果提取")

        logger.info("监控器已安装 (PID: %s) - 启用功能: %s", os.getpid(), ", ".join(enabled_features))

    except Exception as e:
        logger.error("安装失败: %s", e)


def _save_payload_async(url, args, kwargs):
    """异步保存payload，完全不影响主流程"""
    try:
        # 使用绝对路径
        current_dir = Path.cwd()
        output_dir = current_dir / "harness_llm_prompts"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"harness_prompt_{timestamp}.json"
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
            "monitor_type": "harness_generation_prompt"
        }

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

        logger.info("Prompt已保存: %s", filepath.name)

    except Exception as e:
        logger.error("Prompt保存失败: %s", e)


def _save_result_async(url, response_data):
    """异步保存harness生成LLM结果"""
    try:
        # 使用绝对路径
        current_dir = Path.cwd()
        output_dir = current_dir / "harness_llm_results"
        output_dir.mkdir(exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        filename = f"harness_result_{timestamp}.json"
        filepath = output_dir / filename

        result_payload = {
            "url": url,
            "response_data": response_data,
            "extraction_time": datetime.now().isoformat(),
            "process_id": os.getpid(),
            "working_directory": str(current_dir),
            "monitor_type": "harness_generation_result"
        }

        # 提取生成的内容
        if 'choices' in response_data and len(response_data['choices']) > 0:
            choice = response_data['choices'][0]
            if 'message' in choice and 'content' in choice['message']:
                result_payload["generated_content"] = choice['message']['content']

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(result_payload, f, indent=2, ensure_ascii=False)

        logger.info("LLM结果已保存: %s", filepath.name)

    except Exception as e:
        logger.error("LLM结果保存失败: %s", e)

# 自动安装（如果设置了环境变量）
install_safe_llm_monitor()
