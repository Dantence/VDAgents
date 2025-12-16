# agents/__init__.py
"""
漏洞检测智能体模块。

使用方式：
1. 导入并使用注册表：
    from agents import get_agent, detect_by_cwe, get_supported_cwes
    
    # 获取智能体并检测
    agent = get_agent("CWE-125")
    result = agent.detect(code)
    
    # 或直接使用便捷函数
    result = detect_by_cwe("CWE-125", code)
    
2. 获取所有支持的 CWE：
    cwes = get_supported_cwes()
    
3. 查看所有智能体信息：
    agents_info = list_agents()

扩展方式：
要添加新的 CWE 类型，只需在 prompts.py 的 CWE_CONFIGS 中添加配置即可，
智能体会在模块加载时自动注册。
"""

# 导入基础类（可选，用于自定义扩展）
from agents.base_agent import BaseVulnAgent

# 导入注册表功能
from agents.registry import (
    get_agent,
    get_supported_cwes,
    detect_by_cwe,
    list_agents,
    register_agent,
    register_agent_instance,
)

# 导入 prompt 配置功能
from agents.prompts import (
    get_prompt,
    get_description,
    get_all_cwe_ids,
    CWE_CONFIGS,
)

# 确保所有 CWE 智能体被注册（导入时自动执行）
from agents import cwe_agents

# 导入特殊智能体（保持向后兼容）
from agents import common_agent
from agents import review_agent

# 旧的独立 agent 文件已被整合到新架构中
# 使用 detect_by_cwe(cwe_id, code) 代替旧的 CWE_XXX_agent.detect(code)


__all__ = [
    # 基础类
    "BaseVulnAgent",
    # 注册表功能
    "get_agent",
    "get_supported_cwes",
    "detect_by_cwe",
    "list_agents",
    "register_agent",
    "register_agent_instance",
    # Prompt 配置
    "get_prompt",
    "get_description",
    "get_all_cwe_ids",
    "CWE_CONFIGS",
    # 特殊智能体
    "common_agent",
    "review_agent",
    "cwe_agents",
]

