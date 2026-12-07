from aegis.discovery import _extract_html


def test_discovery_extracts_bounded_attack_surface_evidence():
    evidence = _extract_html(
        """
        <title>Training lab</title>
        <script src='/static/app.js'></script>
        <a href='/about'>About</a><a href='https://external.invalid/out'>External</a>
        <form action='/search' method='get'><input name='q'><textarea id='notes'></textarea></form>
        """,
        "http://lab:8001",
    )
    assert evidence["title"] == "Training lab"
    assert evidence["links"] == ["http://lab:8001/about", "http://lab:8001/search"]
    assert evidence["scripts"] == ["http://lab:8001/static/app.js"]
    assert evidence["forms"][0].action == "http://lab:8001/search"
    assert evidence["forms"][0].method == "GET"
    assert evidence["inputs"] == ["notes", "q"]
