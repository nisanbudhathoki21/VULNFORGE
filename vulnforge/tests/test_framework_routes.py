from vulnforge.webapi.framework_routes import analyse_framework_routes

def test_django_laravel_spring_and_dotnet_route_hints(tmp_path):
    files = {
        "urls.py": 'urlpatterns = [path("api/orders/<int:order_id>/", view)]',
        "routes.php": 'Route::get("/api/orders/{id}", [OrderController::class, "show"]);',
        "Orders.java": '@GetMapping("/api/orders/{id}") public Order get() {}',
        "Orders.cs": '[HttpGet("api/orders/{id}")] public IActionResult Get() {}',
    }
    paths=[]
    for name, content in files.items():
        p=tmp_path/name; p.write_text(content); paths.append(p)
    routes, unsupported = analyse_framework_routes(paths)
    assert {r.framework for r in routes} == {"django", "laravel", "spring", "dotnet"}
    assert any("{order_id}" in r.path for r in routes)
    assert not unsupported
