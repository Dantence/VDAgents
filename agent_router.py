"""
agent_router.py

根据给定的一段代码，调用 LLM 做“初步路由判断”，输出它可能涉及的 CWE 类型列表，
用于后续更精细的检测。

当前仅支持以下 5 种 CWE 类型：
- CWE-787  越界写（Out-of-bounds Write）
- CWE-125  越界读（Out-of-bounds Read）
- CWE-703  异常条件检查或处理不当（Improper Check or Handling of Exceptional Conditions）
- CWE-476  空指针解引用（NULL Pointer Dereference）
- CWE-416  释放后使用（Use After Free）

如果判断与上述五类无关，则返回空列表。

依赖外部已实现的函数：
    llm_tool.chat_completion(prompt: str) -> str
"""

import json
from typing import Any, List
from tools import llm_tool
from agents.prompts import get_all_cwe_ids

# 当前支持的 CWE 列表（从 prompts 配置中动态获取）
SUPPORTED_CWES = get_all_cwe_ids()


PROMPT_CWE_ROUTER = """
You are a senior secure code review expert. Perform an *initial security categorization* of the code snippet to determine which CWE types it may involve.

=== SUPPORTED CWE TYPES AND KEY INDICATORS ===

**CWE-787: Out-of-bounds Write**
Key code patterns to look for:
- Array/buffer writes: `buf[i] = x`, `*ptr = x`, `dst[index] = ...`
- Unsafe string/memory APIs: strcpy, strcat, sprintf, memcpy, memmove without size validation
- Loop writes where upper bound may exceed buffer size
- Pointer arithmetic followed by write operations
- Shape/dimension values used to allocate then index buffers
→ Include CWE-787 if: code has WRITE operations with indices/sizes from untrusted sources or lacking bounds checks

**CWE-125: Out-of-bounds Read**
Key code patterns to look for:
- Array/buffer reads: `x = buf[i]`, `x = *ptr`, reading past buffer end
- Loop reads where iteration count may exceed data length
- String operations reading until terminator that may be missing
- Pointer arithmetic followed by read/dereference
- Using length/index values without validation before read
→ Include CWE-125 if: code has READ operations with potentially out-of-range indices

**CWE-703: Improper Check or Handling of Exceptional Conditions**
Key code patterns to look for:
- Function calls whose return value is IGNORED or only PARTIALLY checked (e.g., checking OK but not error cases)
- `if (success) {{ ... }}` without else branch for failure handling
- Loops that may never terminate (missing break/advance condition)
- Input validation gaps (missing type/range/dimension checks)
- Error paths that don't clean up or still use potentially invalid data
- Type mismatches causing overflow (e.g., size_t to int)
→ Include CWE-703 if: code has operations that can fail but failure paths are not fully handled

**CWE-476: NULL Pointer Dereference**
Key code patterns to look for:
- Pointer dereference (`ptr->member`, `*ptr`) WITHOUT prior NULL check
- Return values from GetXxx(), find(), lookup(), malloc(), new(nothrow) used directly
- Chained member access: `a->b->c` where intermediate can be NULL
- NULL check AFTER dereference (wrong order): `if (ptr->x) ... if (!ptr) ...`
- Assert/DCHECK used instead of runtime check before dereference
- map.find() result accessed without checking != end()
→ Include CWE-476 if: code dereferences pointers that could be NULL without proper prior validation

**CWE-416: Use After Free**
Key code patterns to look for:
- `free(ptr)` or `delete ptr` followed by any use of ptr
- Container operations (erase, clear, resize) that invalidate iterators/pointers still in use
- Reference counting bugs (Release() to zero while raw pointers exist)
- Callbacks/timers that may fire after object destruction
- Storing pointers to stack variables or temporaries that go out of scope
- Double free patterns
→ Include CWE-416 if: code accesses memory/objects that may have been freed or invalidated

=== CLASSIFICATION RULES ===

1. **Be inclusive, not exclusive**: If there's a REASONABLE path to a CWE, include it. This is initial triage, not final analysis.

2. **Memory operations often involve multiple CWEs**:
   - Buffer copy with unchecked size → CWE-787 AND CWE-125
   - malloc without NULL check then used → CWE-476 AND CWE-703
   - Free then use → CWE-416 (primary), possibly CWE-476 if set to NULL then dereferenced

3. **Distinguish by operation type**:
   - WRITE out of bounds → CWE-787
   - READ out of bounds → CWE-125
   - Both read and write → include BOTH

4. **CWE-703 vs specific CWEs**:
   - Missing NULL check → CWE-476 (NOT CWE-703)
   - Function return ignored leading to bad state → CWE-703
   - Partial error handling → CWE-703

5. **When uncertain**: Include the CWE. False positives at routing stage are acceptable; false negatives are not.

=== OUTPUT FORMAT (must follow exactly) ===

Return ONLY a JSON object:

{{
  "cwes": ["CWE-xxx", ...]
}}

If no CWE applies, return: {{"cwes": []}}

Do NOT include any explanation or extra fields.

=== CODE TO ANALYZE ===

{code}

Output the JSON object now:"""

def build_router_prompt(code: str) -> str:
    return PROMPT_CWE_ROUTER.format(code=code)


def _extract_json_object(text: str) -> str:
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Cannot locate JSON object in LLM output: {text!r}")
    return text[start : end + 1]


def _parse_cwe_list(response_text: str) -> List[str]:
    json_str = _extract_json_object(response_text)
    obj: Any = json.loads(json_str)

    if "cwes" not in obj:
        raise ValueError(f"'cwes' field not found in JSON: {obj}")

    raw_list = obj["cwes"]

    if raw_list is None:
        return []

    if not isinstance(raw_list, list):
        raise ValueError(f"'cwes' field must be a list, got: {type(raw_list)}")

    result: List[str] = []
    for item in raw_list:
        if not isinstance(item, str):
            continue
        cwe_id = item.strip()
        # 只接受在 SUPPORTED_CWES 列表中的值
        if cwe_id in SUPPORTED_CWES and cwe_id not in result:
            result.append(cwe_id)

    return result

def detect_possible_cwes(code: str) -> List[str]:
    """
    调用 LLM 对一段代码进行初步判断，输出可能存在的 CWE 类型列表。
    当前仅支持的返回 CWE 类型：
        - "CWE-787"
        - "CWE-125"
        - "CWE-703"
        - "CWE-476"
        - "CWE-416"

    如果判断与这五种类型无关，返回空列表。

    依赖外部已实现的函数：
        llm_tool.chat_completion(prompt: str) -> str

    :param code: 源代码字符串
    :return: CWE ID 字符串列表
    :raises RuntimeError: 当 LLM 调用或解析结果失败时抛出
    """
    prompt = build_router_prompt(code)

    try:
        # 假定你在别处已经实现了 llm_tool.chat_completion
        llm_output = llm_tool.chat_completion(prompt)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"llm_tool.chat_completion 调用失败: {e}") from e

    try:
        return _parse_cwe_list(llm_output)
    except Exception as e:  # noqa: BLE001
        # 也可以改成直接返回 [] 并记录日志，这里选择抛异常以便上层感知问题
        raise RuntimeError(
            f"解析 LLM 输出失败: {e}\n原始输出: {llm_output!r}"
        ) from e


if __name__ == "__main__":
    # 简单自测示例（假设 llm_tool.chat_completion 已在同一命名空间中定义）
    demo_code = r"""
    int copy(char *dst, const char *src, int len) {
    char buf[16];
    // 可能存在越界写和越界读
    for (int i = 0; i < len; ++i) {
    buf[i] = src[i];
    }
    char *p = NULL;
    // 可能存在空指针解引用
    if (len > 100) {
    *p = 'A';
    }
    return 0;
    }
    """

    try:
        cwes = detect_possible_cwes(demo_code)
        print("Possible CWEs:", cwes)
    except Exception as exc:  # noqa: BLE001
        print("Error:", exc)