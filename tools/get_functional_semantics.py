from llm_tool import chat_completion

# -*- coding: utf-8 -*-

FUNCTIONAL_SEMANTICS_PROMPT = """
你是一名熟悉软件安全的高级软件工程师。
现在需要你为给定的代码片段撰写一段 **功能语义（Functional Semantics）** 描述。

【任务目标】
请总结这段代码“意图要做什么”，也就是它的高层行为和主要处理步骤，
而不是逐行翻译。

【写作要求】
1. 聚焦于函数 / 模块的**核心目的**，不要解释每一行细节。
2. 用分点方式说明**主要处理步骤**（1、2、3……）。
3. 尽量说明：
   - 输入 / 参数是什么，它们代表什么含义
   - 输出 / 返回值是什么
   - 是否访问外部资源（文件、网络、数据库、环境变量等）
4. **不要**讨论漏洞、安全问题或是否安全，只描述“应有的功能”。
5. 请用**中文**回答。
6. 输出统一使用下面的 Markdown 格式（请严格遵守结构和项目符号）：

功能语义（Functional Semantics）:
- 核心目的：
  - ...
- 主要处理步骤：
  1. ...
  2. ...
  3. ...
- 输入（参数）说明：
  - ...
- 输出说明：
  - ...
- 外部交互（如有则说明，没有则写“无明显外部交互”）：
  - ...

【代码片段】
```code
{code}
如果信息不足，你可以做合理猜测，但请在文中用“（推测）”标注。
"""

def extract_functional_semantics(code: str) -> str:
    prompt = FUNCTIONAL_SEMANTICS_PROMPT.format(code=code)
    result = chat_completion(prompt)
    return result

if __name__ == "__main__":
    sample_code = """
    def is_valid_email(email):
        import re
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
    """
    semantics = extract_functional_semantics(sample_code)
    print(semantics)