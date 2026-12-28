def predict(scenario) -> list[str]:
    info = scenario.info()
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print(number, case["mode"], "| sector", case["sector"], "| edit:", case["edit"], "| version store:", case["version_store"])
        for version, fields in enumerate(case["versions"], 1):
            print("   version", version, fields)

        # TODO: decide what the next read of this sector returns. The five outcomes are:
        # "NO_EFFECT", "SUCCEEDS_CLEANLY", "CORRUPTED_UNDETECTED", "BAD_TAG" and "STALE_VERSION".
        answers.append("BAD_TAG")

    # One outcome for each edit, in this order.
    # For now this says that a tag notices every edit.
    return answers
