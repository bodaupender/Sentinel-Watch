from sentinelwatch_backend import create_app as package_create_app
from sentinelwatch_backend.main import create_app as main_create_app


def test_package_factory_exposes_the_canonical_api():
    package_paths = set(package_create_app().openapi()["paths"])
    main_paths = set(main_create_app().openapi()["paths"])

    assert "/api/v1/agents" in package_paths
    assert "/api/v1/auth/login" in package_paths
    assert package_paths == main_paths
