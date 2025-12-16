# code_enhance.py
"""
安全导向的代码增强模块。

为代码添加安全审计相关的注释，帮助后续专业 Agent 更准确地识别潜在漏洞。
"""

import json
from typing import List, Dict, Any, Optional
from . import llm_tool


def _with_line_numbers(code: str) -> str:
    """
    给代码加上行号，仅用于发给 LLM 参考。
    例如：
       1: int main() {
       2:     return 0;
    """
    return "\n".join(f"{i + 1:4d}: {line}" for i, line in enumerate(code.splitlines()))


# 安全导向的代码增强 Prompt
PROMPT_SECURITY_ENHANCE = """You are a senior security code auditor. Your task is to add security-focused inline comments to the following code to help subsequent vulnerability detection.

=== ANNOTATION REQUIREMENTS ===

Add comments ONLY for the following security-relevant aspects (do NOT add general code explanation comments):

1. **Memory Operations** (Critical for CWE-787, CWE-125, CWE-416)
   - Buffer/array allocations: note the size and source of size value
   - Memory copy/move operations: note source, destination, and length
   - Pointer arithmetic: note the operation and potential range
   - Free/delete operations: note what is being freed
   - Example: `// [MEM] Allocating buffer of size 'len' (user-controlled input)`

2. **Index/Offset Access** (Critical for CWE-787, CWE-125)
   - Array indexing: note the index source and any bounds checks
   - Loop bounds: note the upper/lower limits and their sources
   - Example: `// [INDEX] Accessing arr[i] where i ranges 0 to len-1, no bounds check`

3. **Pointer Usage** (Critical for CWE-476, CWE-416)
   - Pointer dereference: note if NULL check exists before dereference
   - Pointer source: note where the pointer comes from (malloc, function return, parameter)
   - Example: `// [PTR] Dereferencing 'ptr' without prior NULL check`

4. **Input/Data Sources** (Critical for all CWEs)
   - External inputs: user input, file reads, network data, environment variables
   - Untrusted data propagation: trace where untrusted data flows
   - Example: `// [INPUT] 'size' comes from user input via argv[1]`

5. **Error Handling** (Critical for CWE-703)
   - Function return value checks: note if return value is checked
   - Error path handling: note if resources are properly cleaned up
   - Example: `// [ERROR] Return value of malloc() not checked for NULL`

6. **Resource Lifecycle** (Critical for CWE-416)
   - Resource acquisition and release points
   - Scope and lifetime of allocated resources
   - Example: `// [LIFECYCLE] 'buffer' freed here, but ptr still holds reference`

=== OUTPUT FORMAT ===

Return ONLY a JSON array (no other text). Each element is an annotation object:

[
  {{"line": 10, "comment": "// [MEM] Allocating fixed buffer of 16 bytes, may overflow if input > 16"}},
  {{"line": 15, "comment": "// [INDEX] Loop uses i <= len, off-by-one risk if len equals buffer size"}},
  ...
]

- "line": 1-based line number, the comment will be inserted BEFORE this line
- "comment": The complete comment line (including // or # prefix based on language)
- Use the tag format: [MEM], [INDEX], [PTR], [INPUT], [ERROR], [LIFECYCLE]
- Keep comments concise but informative (focus on security implications)
- Use English for comments
- If no security-relevant annotations are needed, return: []

=== CODE TO ANALYZE (with line numbers for reference) ===

```code
{code_with_lines}
```

Now output ONLY the JSON array:"""


PROMPT_SECURITY_ENHANCE_V2 = """You are a senior security code auditor preparing code for vulnerability detection.

=== YOUR TASK ===

Analyze the code and add security-focused annotations as inline comments. These annotations will help subsequent specialized agents detect vulnerabilities more accurately.

=== ANNOTATION CATEGORIES ===

**[ALLOC]** - Memory Allocation
- Note: allocation size, size source (constant/variable/user-input), allocation function
- Flag: dynamic size from untrusted source, potential integer overflow in size calculation

**[BOUNDS]** - Array/Buffer Bounds
- Note: index variable, index range, buffer size, loop conditions
- Flag: missing bounds check, off-by-one patterns (<=, <), index from untrusted source

**[PTR]** - Pointer Safety
- Note: pointer source, NULL check status, dereference location
- Flag: no NULL check before use, potential dangling pointer, use after free risk

**[FREE]** - Deallocation
- Note: what is being freed, pointer state after free
- Flag: double-free risk, use-after-free risk, pointer not nullified

**[INPUT]** - Data Source Tracking
- Note: data origin (user input, file, network, environment)
- Flag: untrusted data used in sensitive operations

**[RET]** - Return Value Handling
- Note: what the function returns, whether return value is checked
- Flag: ignored return value, partial error handling

**[FLOW]** - Control Flow Security
- Note: infinite loop risk, unhandled branches
- Flag: missing else/default, unbounded loops

=== OUTPUT FORMAT ===

Return a JSON array. Each annotation:
{{
  "line": <1-based line number to insert BEFORE>,
  "comment": "// [TAG] annotation text"
}}

Rules:
- Use appropriate comment syntax for the language (// for C/C++/Java, # for Python)
- One annotation per significant security-relevant location
- Be specific about the security concern
- If nothing to annotate, return: []

=== CODE (with line numbers) ===

```
{code_with_lines}
```

Output ONLY the JSON array:"""


def _parse_annotations(response_text: str) -> List[Dict[str, Any]]:
    """
    解析 LLM 返回的 JSON 注释数组。
    
    返回格式：[{"line": int, "comment": str}, ...]
    """
    # 尝试提取 JSON 数组
    text = response_text.strip()
    
    # 如果被 markdown 代码块包裹，去掉
    if text.startswith("```"):
        lines = text.split("\n")
        # 去掉第一行（```json 或 ```）和最后一行（```）
        lines = [l for l in lines if not l.strip().startswith("```")]
        text = "\n".join(lines)
    
    # 找到 JSON 数组的起止位置
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    
    json_str = text[start:end + 1]
    
    try:
        raw_list = json.loads(json_str)
    except json.JSONDecodeError:
        return []
    
    if not isinstance(raw_list, list):
        return []
    
    # 验证并规范化每个注释项
    valid_annotations: List[Dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        if "line" not in item or "comment" not in item:
            continue
        try:
            line_no = int(item["line"])
        except (ValueError, TypeError):
            continue
        comment_text = str(item["comment"]).strip()
        if line_no > 0 and comment_text:
            valid_annotations.append({"line": line_no, "comment": comment_text})
    
    return valid_annotations


def _insert_annotations(code: str, annotations: List[Dict[str, Any]]) -> str:
    """
    将注释插入到代码中。
    
    annotations: [{"line": int, "comment": str}, ...]
    - line 是 1-based 行号，注释插入到该行之前
    """
    if not annotations:
        return code
    
    # 按行号排序
    sorted_annotations = sorted(annotations, key=lambda x: x["line"])
    
    lines = code.splitlines()
    offset = 0  # 插入注释后的偏移量
    
    for ann in sorted_annotations:
        line_idx = ann["line"] - 1  # 转为 0-based
        if line_idx < 0:
            line_idx = 0
        if line_idx > len(lines):
            line_idx = len(lines)
        
        insert_idx = line_idx + offset
        
        # 尝试匹配目标行的缩进
        if insert_idx < len(lines):
            target_line = lines[insert_idx]
            indent = len(target_line) - len(target_line.lstrip())
            indented_comment = " " * indent + ann["comment"]
        else:
            indented_comment = ann["comment"]
        
        lines.insert(insert_idx, indented_comment)
        offset += 1
    
    return "\n".join(lines)


def enhance_code_for_security(code: str, language: str = "C/C++") -> str:
    """
    对代码进行安全导向的增强，添加安全审计相关注释。
    
    这些注释会标注：
    - 内存操作（分配、复制、释放）
    - 索引/边界访问
    - 指针使用情况
    - 数据来源（是否可信）
    - 错误处理情况
    - 资源生命周期
    
    Args:
        code: 原始代码字符串
        language: 代码语言，用于选择注释风格
        
    Returns:
        添加了安全注释的代码字符串
    """
    code_with_lines = _with_line_numbers(code)
    prompt = PROMPT_SECURITY_ENHANCE_V2.format(code_with_lines=code_with_lines)
    
    try:
        response = llm_tool.chat_completion(prompt)
    except Exception as e:
        # 如果 LLM 调用失败，返回原始代码
        print(f"[code_enhance] LLM call failed: {e}")
        return code
    
    annotations = _parse_annotations(response)
    
    if not annotations:
        # 如果没有注释需要添加，返回原始代码
        return code
    
    enhanced_code = _insert_annotations(code, annotations)
    return enhanced_code


def add_comments_to_code(code: str, language: str = "C/C++") -> str:
    """
    [已废弃] 请使用 enhance_code_for_security 代替。
    
    保留此函数以兼容旧代码，内部直接调用 enhance_code_for_security。
    """
    return enhance_code_for_security(code, language)


# ============== 补充：提取关键安全信息的摘要（可选） ==============

PROMPT_SECURITY_SUMMARY = """Analyze this code and extract security-critical information in a structured format.

Code:
```
{code}
```

Return a JSON object with these fields:
{{
  "memory_operations": ["list of memory alloc/free operations with their sizes and sources"],
  "dangerous_functions": ["list of potentially dangerous function calls (strcpy, sprintf, etc.)"],
  "input_sources": ["list of external input sources identified"],
  "unchecked_pointers": ["list of pointers used without NULL checks"],
  "loop_bounds": ["list of loops with their bound expressions and potential risks"],
  "error_handling_gaps": ["list of function calls whose return values are not checked"]
}}

Only include items that are actually present in the code. Empty arrays for missing categories.
Output ONLY the JSON object:"""


def extract_security_summary(code: str) -> Optional[Dict[str, List[str]]]:
    """
    从代码中提取安全关键信息的结构化摘要。
    
    可用于为后续 Agent 提供额外上下文。
    
    Returns:
        包含安全信息的字典，如果提取失败返回 None
    """
    prompt = PROMPT_SECURITY_SUMMARY.format(code=code)
    
    try:
        response = llm_tool.chat_completion(prompt)
    except Exception:
        return None
    
    # 提取 JSON
    text = response.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        return None
    
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return None


# ============== 简单测试 ==============

if __name__ == "__main__":
    sample_code = """\
void process_input(char *user_data, int len) {
    char buf[16];
    char *ptr = NULL;
    
    ptr = malloc(len);
    
    for (int i = 0; i <= len; i++) {
        buf[i] = user_data[i];
    }
    
    strcpy(ptr, user_data);
    
    if (len > 100) {
        free(ptr);
    }
    
    printf("%s", ptr);
}"""

    print("=== Original Code ===")
    print(sample_code)
    print("\n=== Enhanced Code ===")
    enhanced = enhance_code_for_security(sample_code)
    print(enhanced)
