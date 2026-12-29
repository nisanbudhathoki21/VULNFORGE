from vulnforge.webapi.framework_routes import analyse_framework_routes

def test_django_laravel_spring_dotnet_wordpress_next_and_react_hints(tmp_path):
    files = {
      "urls.py": 'urlpatterns = [path("api/orders/<int:order_id>/", view)]',
      "routes.php": 'Route::get("/api/orders/{id}", [OrderController::class, "show"]); register_rest_route("wp/v2", "/users/(?P<id>\\\\d+)", []);',
      "Orders.java": '@GetMapping("/api/orders/{id}") public Order get() {}',
      "Orders.cs": '[HttpGet("api/orders/{id}")] public IActionResult Get() {}',
      "app/api/users/[id]/route.ts": 'export async function GET(request: Request) {}\\nexport async function POST(request: Request) {}',
      "routes.tsx": 'createBrowserRouter([{ path: "/users/:userId" }])',
    }
    paths=[]
    for name, content in files.items():
        p=tmp_path/name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content); paths.append(p)
    routes, unsupported=analyse_framework_routes(paths)
    got={(r.framework,r.method,r.path) for r in routes}
    assert ("django","ROUTE","/api/orders/{order_id}/") in got
    assert ("laravel","GET","/api/orders/{id}") in got
    assert ("wordpress","ROUTE","/wp/v2/users/(?P<id>\\\\d+)") in got
    assert ("spring","GET","/api/orders/{id}") in got
    assert ("dotnet","GET","/api/orders/{id}") in got
    assert ("nextjs-app-router","GET","/api/users/{id}") in got
    assert ("nextjs-app-router","POST","/api/users/{id}") in got
    assert ("react-router","ROUTE","/users/{userId}") in got

def test_source_file_collection_is_bounded_and_skips_vendor_trees(tmp_path):
    from vulnforge.webapi.framework_routes import collect_source_files
    (tmp_path / "src").mkdir()
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "src" / "view.tsx").write_text("const x = 1")
    (tmp_path / "node_modules" / "pkg" / "bad.ts").write_text("const bad = 1")
    files, notes = collect_source_files(tmp_path, max_files=10)
    assert [p.name for p in files] == ["view.tsx"]
    assert not notes

def test_source_file_collection_rejects_non_directory_root(tmp_path):
    import pytest
    from vulnforge.webapi.framework_routes import collect_source_files
    file = tmp_path / "source.py"
    file.write_text("x = 1")
    with pytest.raises(ValueError, match="directory"):
        collect_source_files(file)

def test_source_file_collection_stops_at_file_limit(tmp_path):
    from vulnforge.webapi.framework_routes import collect_source_files
    (tmp_path / "a.py").write_text("a=1")
    (tmp_path / "b.py").write_text("b=1")
    files, notes = collect_source_files(tmp_path, max_files=1)
    assert len(files) == 1
    assert any("file count limit reached" in note for note in notes)
