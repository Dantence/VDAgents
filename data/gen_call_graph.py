import json
import sys
from pathlib import Path
import os
import subprocess
from typing import Dict, Set, Optional, List

from tree_sitter import Language, Parser, Node
import tree_sitter_c as tsc

sys.path.append("..")
from tools import llm_tool, call_graph

# ===================== 初始化 C 语言解析器（py-tree-sitter 0.25+） =====================

C_LANGUAGE = Language(tsc.language())
parser = Parser(C_LANGUAGE)


# ===================== 通用辅助函数 =====================

def traverse_subtree(root: Node):
    """
    遍历从 root 开始的子树（等价于官方示例 traverse_tree 的 Node 版本）。
    深度优先，先序遍历。
    """
    cursor = root.walk()
    visited_children = False

    while True:
        if not visited_children:
            yield cursor.node
            if not cursor.goto_first_child():
                visited_children = True
        elif cursor.goto_next_sibling():
            visited_children = False
        elif not cursor.goto_parent():
            break


def get_first_identifier_text(node: Optional[Node]) -> Optional[str]:
    """
    在 node 的子树中找到第一个 identifier，返回其文本（str）。
    node 允许为 None。
    """
    if node is None:
        return None

    for n in traverse_subtree(node):
        if n.type == "identifier":
            return n.text.decode("utf-8")
    return None


def get_node_source(node: Node) -> str:
    """
    获取某个节点对应的完整源码文本（Node.text 是 bytes，这里转成 str）。
    """
    return node.text.decode("utf-8")


def collect_function_definitions(root: Node) -> Dict[str, Node]:
    """
    找出所有函数定义：返回 {func_name: function_definition_node}
    root 一般传 tree.root_node
    """
    funcs: Dict[str, Node] = {}

    for node in traverse_subtree(root):
        if node.type != "function_definition":
            continue

        # C 语法里，函数名通常在 declarator 里
        declarator = node.child_by_field_name("declarator")
        name: Optional[str] = None

        if declarator is not None:
            name = get_first_identifier_text(declarator)

        if name is None:
            # 兜底：在整个 function_definition 里找第一个 identifier
            name = get_first_identifier_text(node)

        if name is None:
            continue

        funcs[name] = node

    return funcs


def collect_callees_from_function_node(func_node: Node) -> Set[str]:
    """
    在一个函数定义节点内部，找到所有被调用的函数名（callees），返回 set[str]。
    仅分析简单形式：identifier(...) 的调用。
    """
    callees: Set[str] = set()

    for node in traverse_subtree(func_node):
        if node.type != "call_expression":
            continue

        func_expr = node.child_by_field_name("function")
        if func_expr is None:
            continue

        # 常见情况：function 节点本身是 identifier
        if func_expr.type == "identifier":
            name = func_expr.text.decode("utf-8")
            callees.add(name)

    return callees


# ===================== 核心类：单文件调用图分析 =====================

class CSingleFileCallGraph:
    """
    针对单个 C 文件构建调用关系的工具类。
    初始化时解析语法树、收集所有函数定义和调用关系。
    可以从文件路径初始化，也可以从源码字符串初始化。
    """

    def __init__(self, filename: str, code_bytes: Optional[bytes] = None):
        """
        filename: 仅用于展示/标识，可以是实际文件路径，也可以是虚拟名字
        code_bytes: 若为 None，则会从 filename 读取；否则直接使用该源码字节串
        """
        self.filename = filename

        if code_bytes is None:
            with open(filename, "rb") as reader:
                self._code_bytes: bytes = reader.read()
        else:
            self._code_bytes = code_bytes

        self._tree = parser.parse(self._code_bytes)
        self._root: Node = self._tree.root_node

        # {func_name: function_definition_node}
        self._func_defs: Dict[str, Node] = collect_function_definitions(self._root)

        # {func_name: set(callee_names)}
        self._callees_map: Dict[str, Set[str]] = {}
        # {func_name: set(caller_names)}
        self._callers_map: Dict[str, Set[str]] = {}

        self._build_call_maps()

    # ----------- 便捷构造：从源码字符串初始化（新增） -----------

    @classmethod
    def from_code(cls, code: str, filename: str = "<memory>") -> "CSingleFileCallGraph":
        """
        使用一段 C 源码字符串构建调用图。
        filename 仅用于标识/调试，不会去读磁盘。
        """
        code_bytes = code.encode("utf-8")
        return cls(filename=filename, code_bytes=code_bytes)

    # ---------- 内部：构建调用图 ----------

    def _build_call_maps(self) -> None:
        """
        构建：
            - self._callees_map: 每个函数调用了哪些函数
            - self._callers_map: 每个函数被哪些函数调用
        """
        for fname, fnode in self._func_defs.items():
            callees = collect_callees_from_function_node(fnode)
            self._callees_map[fname] = callees

        callers_map: Dict[str, Set[str]] = {}
        for caller, callees in self._callees_map.items():
            for callee in callees:
                callers_map.setdefault(callee, set()).add(caller)
        self._callers_map = callers_map

    # ---------- 对外：查询接口（可选用） ----------

    def get_code_by_function_name(self, function_name: str) -> str:
        """
        根据函数名，返回该函数的完整实现代码。
        如果找不到该函数定义，则返回空字符串 ""。
        """
        node = self._func_defs.get(function_name)
        if node is None:
            return ""
        return get_node_source(node)

    def get_callees_of_function(self, function_name: str) -> List[str]:
        """
        根据函数名，获取该函数的所有 callee（被调用的函数名列表）。
        如果函数不存在或没有 callee，返回空列表。
        """
        callees = self._callees_map.get(function_name)
        if not callees:
            return []
        return sorted(callees)

    def get_callers_of_function(self, function_name: str) -> List[str]:
        """
        根据函数名，获取该函数的所有 caller（调用它的函数名列表）。
        如果没有 caller 或函数不存在，返回空列表。
        """
        callers = self._callers_map.get(function_name)
        if not callers:
            return []
        return sorted(callers)

    # ---------- 输出 DOT：整个文件 ----------

    def to_dot(self) -> str:
        """
        将“单文件调用图”输出为 Graphviz DOT 文本。
        节点：函数名
        边：caller -> callee
        """
        lines: List[str] = []
        lines.append("digraph CallGraph {")
        lines.append("    rankdir=LR;")
        lines.append("    node [shape=ellipse];")

        # 先输出所有函数节点
        for func_name in sorted(self._func_defs.keys()):
            lines.append(f'    "{func_name}";')

        # 再输出调用关系
        for caller, callees in self._callees_map.items():
            for callee in sorted(callees):
                lines.append(f'    "{caller}" -> "{callee}";')

        lines.append("}")
        return "\n".join(lines)

    # ---------- 输出 DOT：以某个函数为入口的子图（新增） ----------

    def to_dot_for_entry(self, entry_func: str) -> str:
        """
        基于 self._callees_map，构建“从 entry_func 出发”的调用子图 DOT。
        - 如果 entry_func 不存在于函数定义中，也会生成一个只有该节点的图。
        - 会包含：
            * entry_func 本身
            * 所有从它出发、通过 callee 关系可达的函数
            * 以及这些边（caller -> callee）
        """
        nodes: Set[str] = set()
        edges: Set[tuple[str, str]] = set()

        # DFS/BFS 都行，这里用简单栈 DFS
        stack: List[str] = [entry_func]

        while stack:
            func = stack.pop()
            if func in nodes:
                continue
            nodes.add(func)

            callees = self._callees_map.get(func, set())
            for callee in sorted(callees):
                edges.add((func, callee))
                # 只有在当前文件中有定义的函数才继续往下展开
                if callee in self._func_defs:
                    stack.append(callee)

        # 构造 DOT
        lines: List[str] = []
        lines.append("digraph CallGraph {")
        lines.append("    rankdir=LR;")
        lines.append("    node [shape=ellipse];")

        for name in sorted(nodes):
            lines.append(f'    "{name}";')

        for caller, callee in sorted(edges):
            lines.append(f'    "{caller}" -> "{callee}";')

        lines.append("}")
        return "\n".join(lines)


# ===================== 工具方法：从代码字符串直接生成 PNG（修改） =====================

OUTPUT_DIR = "/home/dantence/Codes/VDAgents/graphs"

def generate_call_svg_from_code(code: str, function_name: str) -> str:
    """
    给定一段 C 源码字符串和入口函数名：
        - 构建调用图
        - 以 function_name 为入口生成调用子图
        - 调用 `dot` 生成 PNG 文件
        - PNG 写入到：
            /home/dantence/Codes/VDAgents/graphs/<function_name>.png
        - 返回该 PNG 文件的绝对路径

    依赖：
        - 需要系统安装 graphviz，并且 `dot` 命令在 PATH 中
    """
    # 1. 构建单文件调用图（不需要实际文件）
    graph = CSingleFileCallGraph.from_code(code, filename="<memory>")

    # 2. 生成以指定函数为入口的 DOT
    dot_str = graph.to_dot_for_entry(function_name)

    # 3. 确保输出目录存在
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    svg_path = os.path.join(OUTPUT_DIR, f"{function_name}.png")

    # 4. 调用 graphviz 的 dot 命令生成 PNG
    #    把 DOT 通过 stdin 传给 dot
    try:
        subprocess.run(
            ["dot", "-Tpng", "-o", svg_path],
            input=dot_str.encode("utf-8"),
            check=True,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"dot command failed: {e}") from e

    return svg_path




def generate_callgraphs_from_jsonl(jsonl_path: str) -> None:
    """
    从 jsonl 文件中读取每一行 JSON，提取 idx 和 func 字段，
    并调用 generate_call_svg_from_code(func, idx) 生成调用图。
    """
    jsonl_file = Path(jsonl_path)

    if not jsonl_file.is_file():
        raise FileNotFoundError(f"JSONL file not found: {jsonl_file}")

    with jsonl_file.open("r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                # 空行直接跳过
                continue

            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                # 如果某一行 JSON 解析失败，打印提示但不中断整个流程
                print(f"[WARN] Line {line_no}: JSON decode error: {e}")
                continue

            # 按照你的约定字段名获取 idx 和 func
            idx = obj.get("func_name")
            code = obj.get("func")

            if idx is None or code is None:
                print(f"[WARN] Line {line_no}: missing 'idx' or 'func' field, skip.")
                continue

            # 核心调用：为该段代码生成调用图
            try:
                generate_call_svg_from_code(code, idx)
                print(f"[INFO] Line {line_no}: generated call graph for idx={idx}")
            except Exception as e:
                print(f"[ERROR] Line {line_no}: failed to generate call graph for idx={idx}: {e}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python generate_callgraphs.py <path_to_file.jsonl>")
        sys.exit(1)

    jsonl_path = sys.argv[1]
    generate_callgraphs_from_jsonl(jsonl_path)
