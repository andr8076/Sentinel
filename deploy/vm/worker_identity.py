"""Validate worker-reported IDs against accounts resolved by the guest."""

def validate_identity(status, uid, gid):
    if type(status) is not dict:
        raise ValueError("missing worker status")
    for name, expected in (("uid", uid), ("gid", gid)):
        if type(expected) is not int or expected <= 0:
            raise ValueError("invalid role identity")
        for field in (name, "e" + name):
            value = status.get(field)
            if type(value) is not int or value != expected:
                raise ValueError(f"unexpected worker {field}")
        # Linux /proc/self/status includes real, effective, saved and filesystem IDs.
        ids = status.get(name + "_triplet")
        if (type(ids) is not list or len(ids) != 4
                or any(type(i) is not int or i != expected for i in ids)):
            raise ValueError(f"unexpected worker {name} set")
    # Namespace setup may clear supplementary groups.
    groups = status.get("groups")
    if type(groups) is not list or any(type(i) is not int or i != gid for i in groups):
        raise ValueError("unexpected worker supplementary groups")
