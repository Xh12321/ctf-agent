"""回合指令里的共享事实板段落（2026-12-24，Muteki 拆解 L1/L2）。

钉住两件事：
1. 事实板文本出现在简报之后、目标之前（模型最先看到的就是队友已有结论）；
2. 没有事实板时回合指令**逐字不变**——L1 的开关关掉必须回到旧提示词，不能有
   多余空行或占位符，否则 A/B 与回滚都失去意义。
"""
from __future__ import annotations

from backend.ctfagent.agents import prompts


def _build(**kwargs) -> str:
    return prompts.build_turn_instruction(
        3, "10.0.0.5", "（图：空）", "（无）", objective="flag", **kwargs
    )


def test_board_block_is_rendered_right_after_brief():
    board = "## 共享事实板（本局结论，不是对话摘要）\n- ✅ 已核：8080 是 tomcat"
    text = _build(board=board)
    assert board in text
    assert text.index("共享事实板") < text.index("## 当前目标")


def test_missing_board_keeps_template_shape():
    plain = _build()
    assert "共享事实板" not in plain
    # 空 board 与显式空串必须完全一致：不能因为新参数位移出空行
    assert _build(board="") == plain
    assert _build(board="   ") == plain
    # 关掉事实板时提示词与"没有这个功能"逐字相同：标题行后直接是目标段，
    # 中间不多一个空行（否则 A/B 比较的是两份不同的提示词）。
    assert plain.startswith("[ctf-agent 编排器 · 第 3 轮]\n\n## 当前目标")
    assert "\n\n\n## 当前目标" not in plain
