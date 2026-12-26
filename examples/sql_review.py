# Synthetic source review only; AuditGlass does not execute this file.
def bound_lookup(cursor, name):
    return cursor.execute("SELECT COUNT(*) FROM fixture_names WHERE name = ?", (name,))

def risky_construction(cursor, name):
    return cursor.execute(f"SELECT COUNT(*) FROM fixture_names WHERE name = '{name}'")
