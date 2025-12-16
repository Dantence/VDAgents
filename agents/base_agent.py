# base_agent.py
"""
基础智能体类，抽象出所有 CWE 检测智能体的共同逻辑。
"""
import json
from abc import ABC, abstractmethod
from typing import Any, Dict

from tools import llm_tool


class BaseVulnAgent(ABC):
    """
    漏洞检测智能体的基类。
    
    子类只需实现 `cwe_id` 属性和 `prompt_template` 属性即可。
    """
    
    @property
    @abstractmethod
    def cwe_id(self) -> str:
        """返回该智能体负责检测的 CWE ID，如 'CWE-125'"""
        pass
    
    @property
    @abstractmethod
    def prompt_template(self) -> str:
        """
        返回 prompt 模板字符串。
        模板中应包含 {code} 占位符，用于插入待分析的代码。
        """
        pass
    
    @property
    def description(self) -> str:
        """可选：返回该 CWE 类型的简短描述"""
        return ""
    
    def build_prompt(self, code: str) -> str:
        """根据模板构建完整的 prompt"""
        return self.prompt_template.format(code=code)
    
    @staticmethod
    def _extract_json_object(text: str) -> str:
        """从 LLM 返回的文本中提取 JSON 对象"""
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError(f"Cannot locate JSON object in LLM output: {text!r}")
        return text[start : end + 1]
    
    @staticmethod
    def _parse_vuln_flag(response_text: str) -> Dict[str, Any]:
        """解析 LLM 返回的 JSON，提取漏洞标志和原因"""
        json_str = BaseVulnAgent._extract_json_object(response_text)
        obj: Any = json.loads(json_str)
        
        if "vuln" not in obj:
            raise ValueError(f"'vuln' field not found in JSON: {obj}")
        
        vuln_val = obj["vuln"]
        reason = obj.get("reason", "")
        
        return {
            "vuln": bool(vuln_val),
            "reason": reason,
        }
    
    def detect(self, code: str) -> Dict[str, Any]:
        """
        对代码进行漏洞检测。
        
        Args:
            code: 待分析的源代码字符串
            
        Returns:
            包含 'vuln' (bool) 和 'reason' (str) 的字典
            
        Raises:
            RuntimeError: 当 LLM 调用或解析结果失败时抛出
        """
        prompt = self.build_prompt(code)
        
        try:
            llm_output = llm_tool.chat_completion(prompt)
        except Exception as e:
            raise RuntimeError(f"llm_tool.chat_completion call failed: {e}") from e
        
        try:
            result = self._parse_vuln_flag(llm_output)
            print(f"[{self.cwe_id}] Detection result: {result}")
            return result
        except Exception as e:
            raise RuntimeError(
                f"Failed to parse LLM output: {e}\nRaw output: {llm_output!r}"
            ) from e

