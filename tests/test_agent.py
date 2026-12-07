from aegis.agent import create_aegis_agent


def test_deep_agent_constructs_with_native_subagents():
    graph = create_aegis_agent("anthropic:claude-sonnet-4-5")
    assert hasattr(graph, "astream")
    assert graph.name
    tools = graph.get_graph().nodes["tools"].data.tools_by_name
    assert "task" in tools
    assert "execute" not in tools
    assert "write_file" not in tools
    assert "delete" not in tools
