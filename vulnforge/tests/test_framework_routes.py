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
