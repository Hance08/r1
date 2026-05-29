from src.web.template_library import TEMPLATES


class TestTemplateLibrary:
    def test_templates_is_nonempty_list(self):
        assert isinstance(TEMPLATES, list)
        assert len(TEMPLATES) >= 1

    def test_each_template_has_required_keys(self):
        for t in TEMPLATES:
            assert "name" in t, f"Template missing 'name': {t}"
            assert "category" in t, f"Template missing 'category': {t}"
            assert "query" in t, f"Template missing 'query': {t}"

    def test_names_are_unique(self):
        names = [t["name"] for t in TEMPLATES]
        assert len(names) == len(set(names)), f"Duplicate template names: {names}"

    def test_queries_are_nonempty_strings(self):
        for t in TEMPLATES:
            assert isinstance(t["query"], str)
            assert len(t["query"].strip()) > 0, f"Empty query in template: {t['name']}"
