# cwe_agents.py
"""
CWE 漏洞检测智能体的统一定义。

通过工厂模式自动创建所有 CWE 智能体，无需为每种 CWE 单独创建文件。
添加新的 CWE 类型只需要在 prompts.py 中添加对应的 prompt 配置即可。
"""
from agents.base_agent import BaseVulnAgent
from agents.registry import register_agent_instance
from agents.prompts import CWE_CONFIGS, get_prompt, get_description


class CWEAgent(BaseVulnAgent):
    """
    通用 CWE 检测智能体。
    
    通过配置驱动，支持任意 CWE 类型。
    """
    
    def __init__(self, cwe_id: str):
        """
        初始化 CWE 智能体。
        
        Args:
            cwe_id: CWE 标识符，如 "CWE-125"
        """
        self._cwe_id = cwe_id
        self._prompt_template = get_prompt(cwe_id)
        self._description = get_description(cwe_id)
    
    @property
    def cwe_id(self) -> str:
        return self._cwe_id
    
    @property
    def prompt_template(self) -> str:
        return self._prompt_template
    
    @property
    def description(self) -> str:
        return self._description


def create_agent(cwe_id: str) -> CWEAgent:
    """
    创建指定 CWE 类型的智能体。
    
    Args:
        cwe_id: CWE 标识符，如 "CWE-125"
        
    Returns:
        CWEAgent 实例
    """
    return CWEAgent(cwe_id)


def register_all_agents() -> None:
    """
    注册所有在 CWE_CONFIGS 中配置的智能体。
    
    调用此函数后，可以通过 registry.get_agent(cwe_id) 获取对应的智能体。
    """
    for cwe_id in CWE_CONFIGS:
        agent = create_agent(cwe_id)
        register_agent_instance(agent)


# 模块加载时自动注册所有智能体
register_all_agents()


# 为了兼容性，提供直接的 detect 函数
def detect(cwe_id: str, code: str) -> dict:
    """
    便捷函数：根据 CWE ID 检测代码中的漏洞。
    
    Args:
        cwe_id: CWE 标识符，如 "CWE-125"
        code: 待分析的源代码
        
    Returns:
        检测结果字典，包含 'vuln' 和 'reason'
    """
    from agents.registry import detect_by_cwe
    return detect_by_cwe(cwe_id, code)


if __name__ == "__main__":
    # 测试示例
    from agents.registry import get_supported_cwes, list_agents
    
    print("Supported CWEs:", get_supported_cwes())
    print("\nAgent descriptions:")
    for cwe_id, desc in list_agents().items():
        print(f"  {cwe_id}: {desc}")
    
    # 测试检测
    test_code = r"""
    void foo(char *src) {
        char buf[16];
        strcpy(buf, src);
    }
    """
    
    print("\n--- Testing CWE-787 detection ---")
    try:
        result = detect("CWE-787", test_code)
        print(f"Result: {result}")
    except Exception as e:
        print(f"Error: {e}")

