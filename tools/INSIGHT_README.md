# 漏洞洞察抽取与召回系统

本目录包含用于从成对漏洞代码中抽取洞察并在检测时进行召回的工具。

## 概述

系统工作流程：
1. **洞察抽取** (`extract_insights.py`): 从成对的有漏洞/无漏洞代码中，使用 GPT-5 抽取通用的漏洞检测洞察
2. **索引构建** (`build_insight_index.py`): 将有漏洞的代码进行向量化，构建可检索的索引
3. **洞察召回** (在 `mainDetect.py` 中): 检测时用待检测代码与索引中的漏洞代码进行相似度匹配，召回最相似的洞察加入 prompt

## 使用步骤

### 步骤 1: 安装依赖

```bash
pip install sentence-transformers faiss-cpu tqdm
```

### 步骤 2: 抽取洞察

从成对数据集中抽取漏洞洞察：

```bash
cd /path/to/VDAgents

# 使用默认参数
python -m tools.extract_insights

# 或指定参数
python -m tools.extract_insights \
    --input data/primevul_test_paired.jsonl \
    --output data/vulnerability_insights.jsonl \
    --model gpt-5 \
    --workers 4
```

参数说明：
- `--input/-i`: 输入的成对数据集路径
- `--output/-o`: 输出的洞察 JSONL 文件路径
- `--model/-m`: 用于抽取洞察的模型（默认 gpt-5）
- `--workers/-w`: 并发线程数
- `--start/-s`: 起始对索引（用于断点续传）
- `--end/-e`: 结束对索引

### 步骤 3: 构建向量索引

将抽取的洞察构建为可检索的向量索引：

```bash
# 使用默认参数
python -m tools.build_insight_index

# 或指定参数
python -m tools.build_insight_index \
    --input data/vulnerability_insights.jsonl \
    --output data/insight_index \
    --model microsoft/codebert-base
```

参数说明：
- `--input/-i`: 洞察 JSONL 文件路径
- `--output/-o`: 索引输出路径（不含扩展名）
- `--model/-m`: 用于向量化的模型（默认 microsoft/codebert-base）
- `--no-faiss`: 禁用 FAISS 加速（使用 numpy 计算）

### 步骤 4: 运行检测

索引构建完成后，`mainDetect.py` 会自动加载并使用洞察进行增强检测：

```bash
python mainDetect.py
```

## 文件说明

### extract_insights.py

从成对代码中抽取洞察，输出格式为 JSONL，每行包含：

```json
{
    "cve": "CVE-2022-12345",
    "cwe": ["CWE-125"],
    "difference_summary": "修复前后的差异摘要",
    "root_cause": "漏洞根因分析",
    "fix_explanation": "修复方式说明",
    "general_pattern": "通用检测模式",
    "key_indicators": ["指标1", "指标2", "指标3"],
    "detection_guidance": "检测建议",
    "vulnerable_func": "有漏洞的代码",
    "patched_func": "修复后的代码",
    "pair_idx": 0
}
```

### build_insight_index.py

提供 `InsightIndex` 类，核心方法：

- `build_index(insights_path)`: 从洞察文件构建索引
- `save()` / `load()`: 保存/加载索引
- `search(query_code, top_k=3)`: 搜索相似洞察
- `format_insights_for_prompt(insights)`: 将洞察格式化为可加入 prompt 的文本

### mainDetect.py 中的集成

在检测流程中：

1. `retrieve_insights(code)` 函数召回 top-3 相似洞察
2. 洞察被格式化后添加到每个 CWE agent 的输入中
3. LLM 参考这些洞察进行更准确的漏洞判断

## 自定义配置

### 修改召回数量

在 `mainDetect.py` 中修改 `retrieve_insights()` 的 `top_k` 参数：

```python
insights = retrieve_insights(code, top_k=5)  # 召回 5 个
```

### 修改相似度阈值

在 `build_insight_index.py` 的 `search()` 方法中修改 `min_similarity` 参数：

```python
results = index.search(code, top_k=3, min_similarity=0.5)  # 最低相似度 0.5
```

### 更换 Embedding 模型

可选的代码 embedding 模型：

- `microsoft/codebert-base` (默认)
- `microsoft/graphcodebert-base`
- `sentence-transformers/all-mpnet-base-v2`
- `BAAI/bge-base-en-v1.5`

## 注意事项

1. 首次运行会下载 embedding 模型（约 400MB）
2. 抽取洞察需要调用 LLM API，请确保 API 配置正确
3. 如果数据集很大，建议分批次抽取（使用 `--start` 和 `--end` 参数）
4. 索引文件包含 `.pkl` 和 `.faiss` 两个文件

