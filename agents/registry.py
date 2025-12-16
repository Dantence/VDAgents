# registry.py
"""
智能体注册表，用于管理所有 CWE 检测智能体。

使用方式：
1. 使用装饰器注册：
   @register_agent
   class MyCWEAgent(BaseVulnAgent):
       ...

2. 获取智能体：
   agent = get_agent("CWE-125")
   result = agent.detect(code)
   
3. 获取所有已注册的 CWE ID：
   cwe_ids = get_supported_cwes()
"""
from typing import Dict, List, Optional, Type

from agents.base_agent import BaseVulnAgent


# 全局智能体注册表：CWE ID -> 智能体实例
_AGENT_REGISTRY: Dict[str, BaseVulnAgent] = {}


def register_agent(agent_class: Type[BaseVulnAgent]) -> Type[BaseVulnAgent]:
    """
    装饰器：注册一个智能体类到全局注册表。
    
    使用示例：
        @register_agent
        class CWE125Agent(BaseVulnAgent):
            ...
    """
    # 创建实例并注册
    instance = agent_class()
    cwe_id = instance.cwe_id
    
    if cwe_id in _AGENT_REGISTRY:
        raise ValueError(f"Agent for {cwe_id} is already registered")
    
    _AGENT_REGISTRY[cwe_id] = instance
    return agent_class


def register_agent_instance(agent: BaseVulnAgent) -> None:
    """
    直接注册一个智能体实例到全局注册表。
    
    使用示例：
        agent = CWE125Agent()
        register_agent_instance(agent)
    """
    cwe_id = agent.cwe_id
    
    if cwe_id in _AGENT_REGISTRY:
        raise ValueError(f"Agent for {cwe_id} is already registered")
    
    _AGENT_REGISTRY[cwe_id] = agent


def get_agent(cwe_id: str) -> Optional[BaseVulnAgent]:
    """
    根据 CWE ID 获取对应的智能体实例。
    
    Args:
        cwe_id: CWE 标识符，如 "CWE-125"
        
    Returns:
        对应的智能体实例，如果未注册则返回 None
    """
    return _AGENT_REGISTRY.get(cwe_id)


def get_supported_cwes() -> List[str]:
    """
    获取所有已注册的 CWE ID 列表。
    
    Returns:
        已注册的 CWE ID 列表
    """
    return list(_AGENT_REGISTRY.keys())


def detect_by_cwe(cwe_id: str, code: str) -> Dict:
    """
    根据 CWE ID 调用对应智能体进行检测的便捷方法。
    
    Args:
        cwe_id: CWE 标识符，如 "CWE-125"
        code: 待分析的源代码
        
    Returns:
        检测结果字典，包含 'vuln' 和 'reason'
        如果智能体未注册，返回空字典
    """
    agent = get_agent(cwe_id)
    if agent is None:
        print(f"Warning: No agent registered for {cwe_id}")
        return {}
    return agent.detect(code)


def list_agents() -> Dict[str, str]:
    """
    列出所有已注册的智能体及其描述。
    
    Returns:
        字典，键为 CWE ID，值为描述
    """
    return {
        cwe_id: agent.description
        for cwe_id, agent in _AGENT_REGISTRY.items()
    }

