# build_insight_index.py
"""
构建洞察向量索引。

使用有漏洞的代码进行向量化，对应的洞察不参与向量化。
在检测时，用待检测代码与有漏洞代码进行相似度匹配，召回最相似的洞察。
"""

import json
import os
import pickle
from pathlib import Path
from typing import List, Dict, Any, Tuple
import numpy as np
from tqdm import tqdm

# 尝试导入 sentence-transformers
try:
    from sentence_transformers import SentenceTransformer
    HAS_SENTENCE_TRANSFORMERS = True
except ImportError:
    HAS_SENTENCE_TRANSFORMERS = False
    print("Warning: sentence-transformers not installed. Please run: pip install sentence-transformers")

# 尝试导入 faiss
try:
    import faiss
    HAS_FAISS = True
except ImportError:
    HAS_FAISS = False
    print("Warning: faiss not installed. Will use numpy-based similarity search.")


class InsightIndex:
    """洞察索引类，支持基于代码相似度的洞察召回。"""
    
    def __init__(
        self,
        model_name: str = "microsoft/codebert-base",
        index_path: str = "data/insight_index",
        use_faiss: bool = True
    ):
        """
        初始化洞察索引。
        
        Args:
            model_name: 用于编码代码的模型名称
            index_path: 索引存储路径（不含扩展名）
            use_faiss: 是否使用 FAISS 加速检索
        """
        self.model_name = model_name
        self.index_path = index_path
        self.use_faiss = use_faiss and HAS_FAISS
        
        self.model = None
        self.index = None  # FAISS index 或 None
        self.embeddings = None  # numpy array of embeddings
        self.insights = []  # 洞察列表
        self.vulnerable_codes = []  # 有漏洞代码列表
        
    def _load_model(self):
        """延迟加载模型。"""
        if self.model is None:
            if not HAS_SENTENCE_TRANSFORMERS:
                raise ImportError("sentence-transformers is required. Install with: pip install sentence-transformers")
            print(f"Loading embedding model: {self.model_name}")
            self.model = SentenceTransformer(self.model_name)
            
    def _encode(self, texts: List[str], batch_size: int = 32, show_progress: bool = True) -> np.ndarray:
        """
        将文本列表编码为向量。
        
        Args:
            texts: 文本列表
            batch_size: 批次大小
            show_progress: 是否显示进度条
            
        Returns:
            编码后的向量数组
        """
        self._load_model()
        embeddings = self.model.encode(
            texts,
            batch_size=batch_size,
            show_progress_bar=show_progress,
            convert_to_numpy=True,
            normalize_embeddings=True  # 归一化以便使用内积计算相似度
        )
        return embeddings
    
    def build_index(self, insights_path: str, save: bool = True) -> None:
        """
        从洞察文件构建索引。
        
        Args:
            insights_path: 洞察 JSONL 文件路径
            save: 是否保存索引到磁盘
        """
        print(f"Loading insights from {insights_path}...")
        
        self.insights = []
        self.vulnerable_codes = []
        
        with open(insights_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    insight = json.loads(line)
                    self.insights.append(insight)
                    # 使用有漏洞的代码作为索引键
                    self.vulnerable_codes.append(insight.get("vulnerable_func", ""))
        
        print(f"Loaded {len(self.insights)} insights.")
        
        if not self.insights:
            print("No insights to index.")
            return
        
        # 编码有漏洞的代码
        print("Encoding vulnerable code snippets...")
        self.embeddings = self._encode(self.vulnerable_codes)
        
        # 构建 FAISS 索引（如果可用）
        if self.use_faiss:
            print("Building FAISS index...")
            dimension = self.embeddings.shape[1]
            # 使用内积索引（因为我们已经归一化了向量）
            self.index = faiss.IndexFlatIP(dimension)
            self.index.add(self.embeddings.astype('float32'))
            print(f"FAISS index built with {self.index.ntotal} vectors.")
        
        if save:
            self.save()
            
    def save(self) -> None:
        """保存索引到磁盘。"""
        os.makedirs(os.path.dirname(self.index_path) or ".", exist_ok=True)
        
        # 保存元数据和嵌入
        data = {
            "model_name": self.model_name,
            "insights": self.insights,
            "vulnerable_codes": self.vulnerable_codes,
            "embeddings": self.embeddings
        }
        
        with open(f"{self.index_path}.pkl", "wb") as f:
            pickle.dump(data, f)
        
        # 如果使用 FAISS，单独保存索引
        if self.use_faiss and self.index is not None:
            faiss.write_index(self.index, f"{self.index_path}.faiss")
        
        print(f"Index saved to {self.index_path}.pkl")
        
    def load(self) -> bool:
        """
        从磁盘加载索引。
        
        Returns:
            是否成功加载
        """
        pkl_path = f"{self.index_path}.pkl"
        if not os.path.exists(pkl_path):
            return False
        
        print(f"Loading index from {pkl_path}...")
        with open(pkl_path, "rb") as f:
            data = pickle.load(f)
        
        self.model_name = data.get("model_name", self.model_name)
        self.insights = data.get("insights", [])
        self.vulnerable_codes = data.get("vulnerable_codes", [])
        self.embeddings = data.get("embeddings")
        
        # 尝试加载 FAISS 索引
        faiss_path = f"{self.index_path}.faiss"
        if self.use_faiss and os.path.exists(faiss_path):
            self.index = faiss.read_index(faiss_path)
            print(f"FAISS index loaded with {self.index.ntotal} vectors.")
        
        print(f"Loaded {len(self.insights)} insights from index.")
        return True
    
    def search(
        self,
        query_code: str,
        top_k: int = 3,
        min_similarity: float = 0.0
    ) -> List[Tuple[Dict[str, Any], float]]:
        """
        搜索与给定代码最相似的洞察。
        
        Args:
            query_code: 待检测的代码
            top_k: 返回最相似的 K 个洞察
            min_similarity: 最小相似度阈值
            
        Returns:
            [(insight, similarity), ...] 按相似度降序排列
        """
        if not self.insights or self.embeddings is None:
            return []
        
        # 编码查询代码
        query_embedding = self._encode([query_code], show_progress=False)
        
        if self.use_faiss and self.index is not None:
            # 使用 FAISS 检索
            scores, indices = self.index.search(
                query_embedding.astype('float32'),
                min(top_k, len(self.insights))
            )
            
            results = []
            for score, idx in zip(scores[0], indices[0]):
                if idx >= 0 and score >= min_similarity:
                    results.append((self.insights[idx], float(score)))
            return results
        else:
            # 使用 numpy 计算相似度
            similarities = np.dot(self.embeddings, query_embedding.T).flatten()
            
            # 获取 top_k 索引
            top_indices = np.argsort(similarities)[::-1][:top_k]
            
            results = []
            for idx in top_indices:
                if similarities[idx] >= min_similarity:
                    results.append((self.insights[idx], float(similarities[idx])))
            return results
    
    def format_insights_for_prompt(
        self,
        insights: List[Tuple[Dict[str, Any], float]],
        max_length: int = 3000
    ) -> str:
        """
        将召回的洞察格式化为可加入 prompt 的字符串。
        
        Args:
            insights: [(insight, similarity), ...] 列表
            max_length: 最大字符数限制
            
        Returns:
            格式化后的洞察字符串
        """
        if not insights:
            return ""
        
        parts = []
        total_length = 0
        
        for i, (insight, similarity) in enumerate(insights, 1):
            insight_text = f"""
### Similar Vulnerability Pattern #{i} (Similarity: {similarity:.3f})
- **CVE**: {insight.get('cve', 'Unknown')}
- **CWE**: {insight.get('cwe', 'Unknown')}
- **Root Cause**: {insight.get('root_cause', 'N/A')}
- **Detection Pattern**: {insight.get('general_pattern', 'N/A')}
- **Key Indicators**: {', '.join(insight.get('key_indicators', []))}
- **Detection Guidance**: {insight.get('detection_guidance', 'N/A')}
"""
            if total_length + len(insight_text) > max_length:
                break
            parts.append(insight_text)
            total_length += len(insight_text)
        
        if not parts:
            return ""
        
        header = """
## Retrieved Vulnerability Insights from Similar Code Patterns

The following are insights extracted from similar vulnerable code patterns. 
Use these as reference to help identify potential vulnerabilities in the target code:
"""
        return header + "\n".join(parts)


def build_index_main():
    """命令行入口：构建索引。"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Build insight index from extracted insights")
    parser.add_argument("--input", "-i", type=str,
                        default="data/vulnerability_insights.jsonl",
                        help="Input insights JSONL path")
    parser.add_argument("--output", "-o", type=str,
                        default="data/insight_index",
                        help="Output index path (without extension)")
    parser.add_argument("--model", "-m", type=str,
                        default="microsoft/codebert-base",
                        help="Embedding model name")
    parser.add_argument("--no-faiss", action="store_true",
                        help="Disable FAISS indexing")
    
    args = parser.parse_args()
    
    index = InsightIndex(
        model_name=args.model,
        index_path=args.output,
        use_faiss=not args.no_faiss
    )
    
    index.build_index(args.input)
    print("Index building completed.")


def test_search():
    """测试搜索功能。"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Test insight search")
    parser.add_argument("--index", "-i", type=str,
                        default="data/insight_index",
                        help="Index path (without extension)")
    parser.add_argument("--code", "-c", type=str,
                        required=True,
                        help="Code snippet to search for")
    parser.add_argument("--top-k", "-k", type=int,
                        default=3,
                        help="Number of results to return")
    
    args = parser.parse_args()
    
    index = InsightIndex(index_path=args.index)
    if not index.load():
        print("Failed to load index.")
        return
    
    results = index.search(args.code, top_k=args.top_k)
    
    print(f"\nTop {len(results)} similar insights:\n")
    for i, (insight, similarity) in enumerate(results, 1):
        print(f"--- Result #{i} (Similarity: {similarity:.4f}) ---")
        print(f"CVE: {insight.get('cve', 'Unknown')}")
        print(f"CWE: {insight.get('cwe', 'Unknown')}")
        print(f"Root Cause: {insight.get('root_cause', 'N/A')}")
        print(f"General Pattern: {insight.get('general_pattern', 'N/A')}")
        print()


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == "search":
        sys.argv.pop(1)
        test_search()
    else:
        build_index_main()

