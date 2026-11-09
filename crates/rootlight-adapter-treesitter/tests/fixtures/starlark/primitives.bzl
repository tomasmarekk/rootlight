# Written Starlark primitives preserve exact source-owned declarations.
# Physical byte offsets include neutral Unicode markers: λ😀.
DOCKER_REGISTRY_URL = "localhost:5000"

def image_registry(registry):
    selected = registry
    return selected

REGISTERED_REGISTRY = image_registry(DOCKER_REGISTRY_URL)
