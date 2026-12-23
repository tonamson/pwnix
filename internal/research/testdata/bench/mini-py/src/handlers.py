# Synthetic benchmark fixture. Planted canary: password = "BENCHSECRET_PY_4b7d1e"


def read_file(request):
    name = request.args.get("name")
    return open(name).read()
