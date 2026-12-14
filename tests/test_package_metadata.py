from app.services.package_metadata import describe_package, summarize


def test_declared_metadata_and_revision():
    item = describe_package("libdemo2", "1:2.0-rc1-3~bpo12+1", "deb", source="demo", origin="Mirror")
    assert (item["source"], item["name"], item["origin"]) == ("demo", "libdemo2", "Mirror")
    assert (item["epoch"], item["upstream"], item["revision"]) == ("1", "2.0-rc1", "3~bpo12+1")
    assert item["backport_hint"]


def test_hints_are_not_repository_identity():
    item = describe_package("sample-4", "4.1-1.pgdg24.04+2", "deb")
    assert item["hints"] == ["pgdg"]
    assert item["source"] is item["origin"] is None
    assert describe_package("native", "2.1", "deb")["revision"] is None
    assert describe_package("sample", "1-2ubuntu3~ppa1", "deb")["hints"] == ["ppa", "ubuntu"]


def test_unknown_formats_keep_raw_data():
    rows = [dict(name="example", version=v, family=f) for v, f in
            [("1.0-2.el9", "rpm"), ("unknown", "deb"), ("1-", "deb"), ("2.0", "deb")]]
    assert summarize(rows)["unparsed"] == 3
    for row in rows:
        assert describe_package(**row)["version"] == row["version"]
