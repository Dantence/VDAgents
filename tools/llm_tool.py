# llm_tool.py
import requests
import re
import time
import base64
from pathlib import Path
from typing import Optional



BASE_URL = "https://api.mnapi.com/v1"
# API_KEY = "sk-LERfEqH5Wag0AEyfiC91263SGhK2QGEuOVmO7lvsV1OgjP1K"
API_KEY = "sk-OQqWrPGQBU4w3T9t3xioUTOR8TtxtVDjojD2VoZZa3wbNBqk"
model = "gpt-4o-2024-08-06"
# vis_model = "qwen3-vl-235b-a22b-thinking"
vis_model = "gpt-4o-2024-08-06"
# vis_model = "gpt-4o-2024-08-06"

# 错误重试相关配置
MAX_RETRIES = 3
RETRY_BACKOFF_BASE = 1.0  # 初始退避时间（秒）


class LLMError(Exception):
    """自定义异常，用于封装 LLM API 调用相关错误。"""
    pass


def _strip_think_blocks(text: str) -> str:
    """
    移除回复中的 <think> ... </think> 内容块，让调用方看不到模型的中间思考过程。

    - 使用非贪婪匹配，防止一次性吃掉太多内容
    - DOTALL 让 . 可以跨行匹配
    - 支持出现多段 <think>...</think>
    """
    if not text:
        return text

    # 去掉所有 <think>...</think> 块
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)

    # 再简单 strip 一下首尾空白
    return cleaned.strip()




def chat_completion(
    prompt: str,
    *,
    timeout: int = 1200,
    model: str = model,
) -> str:
    """
    调用通用 Chat Completion 接口（文本输入）。

    参数：
        prompt: 传给 LLM 的用户输入（字符串）。
        timeout: 请求超时时间（秒），默认 1200。
        model: 使用的模型名称，默认使用全局的 model 变量。

    返回：
        LLM 返回的纯文本内容（已经移除了 <think>...</think>）.

    可能抛出：
        LLMError: 当 HTTP 请求失败或返回结构异常时抛出。
    """
    url = f"{BASE_URL}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {API_KEY}",
    }

    payload = {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": prompt,
            }
        ],
        "temperature": 0.1,
        "max_tokens": 16384,
    }

    last_error: Optional[Exception] = None
    delay = RETRY_BACKOFF_BASE

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        except requests.RequestException as e:
            # 网络层面的错误（连接失败、超时等），可以重试
            last_error = LLMError(f"Failed to call LLM API: {e}")
            if attempt == MAX_RETRIES:
                raise last_error
            time.sleep(delay)
            delay *= 2
            continue

        if resp.status_code != 200:
            # 尝试从返回体中拿到错误信息
            try:
                err_json = resp.json()
            except Exception:
                err_json = resp.text

            error = LLMError(
                f"LLM API returned non-200 status code: {resp.status_code}, "
                f"body: {err_json}"
            )

            # 对于 5xx / 429 这类服务器或限流错误，进行重试；其他状态码直接抛出
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                last_error = error
                if attempt == MAX_RETRIES:
                    raise last_error
                time.sleep(delay)
                delay *= 2
                continue
            else:
                raise error

        # 到这里说明 HTTP 状态码是 200，开始解析返回内容
        try:
            data = resp.json()
            raw_content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as e:
            # 返回结构异常一般不是瞬时错误，不再重试，直接抛出
            raise LLMError(f"Unexpected response format from LLM API: {resp.text}") from e

        # 关键一步：移除 <think>...</think> 内容
        return _strip_think_blocks(raw_content)

    # 理论上不会走到这里，如果到了这里，说明所有重试都失败了
    if last_error:
        raise last_error
    raise LLMError("Unknown error when calling LLM API.")


def chat_completion_with_image(
    prompt: str,
    path: str,
    timeout: int = 1200,
    model: str = vis_model,
) -> str:
    """
    带图片输入的 Chat Completion 接口。

    参数：
        prompt: 文本提示。
        path: 本地图片文件路径。
        timeout: 请求超时时间（秒），默认 1200。
        model: 使用的模型名称，默认使用全局的 model 变量。

    返回：
        LLM 返回的纯文本内容（已经移除了 <think>...</think>）.

    可能抛出：
        LLMError: 当 HTTP 请求失败或返回结构异常时抛出。
    """
    url = f"{BASE_URL}/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {API_KEY}",
    }

    if path == "":
        print("No image provided for chat_completion_with_image.")

    payload = {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {
                        "type": "image_url",
                        # "image_url": {"url": image_data_url},
                        "image_url": {"url": path},
                        
                    },
                ],
            }
        ],
        "temperature": 0.1,
        "max_tokens": 16384,
    }

    last_error: Optional[Exception] = None
    delay = RETRY_BACKOFF_BASE

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        except requests.RequestException as e:
            last_error = LLMError(f"Failed to call LLM API (image): {e}")
            if attempt == MAX_RETRIES:
                raise last_error
            time.sleep(delay)
            delay *= 2
            continue

        if resp.status_code != 200:
            try:
                err_json = resp.json()
            except Exception:
                err_json = resp.text

            error = LLMError(
                f"LLM API (image) returned non-200 status code: {resp.status_code}, "
                f"body: {err_json}"
            )

            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                last_error = error
                if attempt == MAX_RETRIES:
                    raise last_error
                time.sleep(delay)
                delay *= 2
                continue
            else:
                raise error

        try:
            data = resp.json()
            raw_content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as e:
            raise LLMError(
                f"Unexpected response format from LLM API (image): {resp.text}"
            ) from e

        return _strip_think_blocks(raw_content)

    if last_error:
        raise last_error
    raise LLMError("Unknown error when calling LLM API (image).")


if __name__ == "__main__":
    # 简单手动测试
    test_prompt = "简单介绍一下你自己，并说一句你好。"
    try:
        output = chat_completion(test_prompt)
        print("LLM output (without <think>):")
        print(output)
    except LLMError as e:
        print("Error:", e)

    # 示例：带图片的调用（请自行替换图片路径）
    # try:
    #     img_output = chat_completion_with_image("描述这张图片。", "https://pic7.fukit.cn/autoupload/km-cvBepc651xngpqBCEdtiO_OyvX7mIgxFBfDMDErs/default/callgraph.png")
    #     print("LLM (with image) output (without <think>):")
    #     print(img_output)
    # except LLMError as e:
    #     print("Image Error:", e)
