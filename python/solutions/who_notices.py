def predict(scenario) -> list[str]:
    return [what_the_read_returns(case) for case in scenario.info()["cases"]]


def what_the_read_returns(case):
    mode, edit, versions = case["mode"], case["edit"], case["versions"]
    latest = versions[-1]
    has_tag = mode.startswith("AES-GCM")

    if edit["kind"] == "restore_sector":
        # The old bytes were written here with the right key, so every mode accepts them, and a tag
        # verifies. Only a version store that the attacker cannot change knows that they are old.
        if case["version_store"] == "protected":
            return "STALE_VERSION"
        data = versions[edit["version"] - 1]
    elif has_tag:
        return "BAD_TAG"  # any other edit breaks the tag
    elif edit["kind"] == "copy_block":
        old = versions[edit["version"] - 1]
        if mode == "XTS-AES":
            # Each block is encrypted alone, so the old block brings back its old text.
            data = list(latest)
            data[edit["block"]] = old[edit["block"]]
        else:
            # EME2 mixes the whole sector. The block only fits if the two texts are the same.
            data = latest if old == latest else None
    else:
        data = None  # a flipped bit or another sector: noise, and no error

    if data == latest:
        return "NO_EFFECT"
    if data in versions:
        return "SUCCEEDS_CLEANLY"
    return "CORRUPTED_UNDETECTED"
