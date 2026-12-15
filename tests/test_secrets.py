from click.testing import CliRunner
from cryptography.fernet import Fernet
from datasette import hookimpl
from datasette.cli import cli
from datasette.plugins import pm
from datasette_test import Datasette, actor_cookie
from datasette_secrets import get_secret, Secret, get_config
import pytest
import re
from unittest.mock import ANY

TEST_ENCRYPTION_KEY = "-LujHtwFWGaBpznrV1zduoZBmCnMOW7J0H5hmeXgAVo="


def get_internal_database(ds):
    if hasattr(ds, "get_internal_database"):
        return ds.get_internal_database()
    else:
        return ds.get_database("_internal")


def test_generate_command():
    runner = CliRunner()
    result = runner.invoke(cli, ["secrets", "generate-encryption-key"])
    assert result.exit_code == 0
    key = result.output.strip()
    key_bytes = key.encode("utf-8")
    # This will throw an exception if key is invalid:
    key = Fernet(key_bytes)
    message = b"Secret message"
    assert key.decrypt(key.encrypt(message)) == message


@pytest.fixture
def use_actors_plugin():
    class ActorPlugin:
        __name__ = "ActorPlugin"

        @hookimpl
        def actors_from_ids(self, actor_ids):
            return {
                id: {
                    "id": id,
                    "username": id.upper(),
                }
                for id in actor_ids
            }

    pm.register(ActorPlugin(), name="ActorPlugin")
    yield
    pm.unregister(name="ActorPlugin")


@pytest.fixture
def register_multiple_secrets():
    class SecretOnePlugin:
        __name__ = "SecretOnePlugin"

        @hookimpl
        def register_secrets(self):
            return [
                Secret(
                    name="OPENAI_API_KEY",
                    obtain_url="https://platform.openai.com/api-keys",
                    obtain_label="Get an OpenAI API key",
                ),
                Secret(
                    name="ANTHROPIC_API_KEY", description="A key for Anthropic's API"
                ),
            ]

    class SecretTwoPlugin:
        __name__ = "SecretTwoPlugin"

        @hookimpl
        def register_secrets(self):
            return [
                Secret(
                    name="OPENAI_API_KEY",
                    description="Just a description but should be ignored",
                ),
                Secret(
                    name="OPENCAGE_API_KEY",
                    description="The OpenCage Geocoder",
                    obtain_url="https://opencagedata.com/dashboard",
                    obtain_label="Get an OpenCage API key",
                ),
            ]

    pm.register(SecretTwoPlugin(), name="SecretTwoPlugin")
    pm.register(SecretOnePlugin(), name="SecretOnePlugin")
    yield
    pm.unregister(name="SecretOnePlugin")
    pm.unregister(name="SecretTwoPlugin")


@pytest.fixture
def ds():
    return Datasette(
        plugin_config={
            "datasette-secrets": {
                "database": "_internal",
                "encryption-key": TEST_ENCRYPTION_KEY,
            }
        },
        permissions={"manage-secrets": {"id": "admin"}},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,verb,data",
    (
        ("/-/secrets", "GET", None),
        ("/-/secrets/EXAMPLE_SECRET", "GET", None),
    ),
)
@pytest.mark.parametrize("user", (None, "admin", "other"))
async def test_permissions(ds, path, verb, data, user):
    method = ds.client.get if verb == "GET" else ds.client.post
    kwargs = {}
    if user:
        kwargs["cookies"] = {
            "ds_actor": actor_cookie(ds, {"id": user}),
        }
    if data:
        kwargs["data"] = data
    response = await method(path, **kwargs)
    menu_link = re.search(
        r'<a href="/-/secrets"[^>]*>Manage secrets</a>', response.text
    )
    if user == "admin":
        assert response.status_code == 200
        assert menu_link
    else:
        assert response.status_code == 403
        assert not menu_link


@pytest.mark.asyncio
async def test_set_secret(ds, use_actors_plugin):
    cookies = {"ds_actor": actor_cookie(ds, {"id": "admin"})}
    get_response = await ds.client.get("/-/secrets/EXAMPLE_SECRET", cookies=cookies)
    assert 'type="submit" value="Add secret"' in get_response.text
    assert re.search(r"<textarea [^>]*required[^>]*></textarea>", get_response.text)
    # Older Datasette versions set a CSRF cookie.
    csrftoken = get_response.cookies.get("ds_csrftoken", "")
    cookies.update(get_response.cookies)
    post_response = await ds.client.post(
        "/-/secrets/EXAMPLE_SECRET",
        cookies=cookies,
        data={"secret": "new-secret-value", "note": "new-note", "csrftoken": csrftoken},
    )
    assert post_response.status_code == 302
    assert post_response.headers["Location"] == "/-/secrets"
    internal_db = get_internal_database(ds)
    secrets = await internal_db.execute("select * from datasette_secrets")
    rows = [dict(r) for r in secrets.rows]
    assert rows == [
        {
            "id": 1,
            "name": "EXAMPLE_SECRET",
            "note": "new-note",
            "version": 1,
            "encrypted": ANY,
            "encryption_key_name": "default",
            "created_at": ANY,
            "created_by": "admin",
            "updated_at": ANY,
            "updated_by": "admin",
            "deleted_at": None,
            "deleted_by": None,
            "last_used_at": None,
            "last_used_by": None,
        }
    ]
    # Decrypt the secret
    key = Fernet(TEST_ENCRYPTION_KEY.encode("utf-8"))
    encrypted = rows[0]["encrypted"]
    decrypted = key.decrypt(encrypted)
    assert decrypted == b"new-secret-value"

    # Check that the listing is as expected, including showing the actor username
    response = await ds.client.get("/-/secrets", cookies=cookies)
    assert response.status_code == 200
    assert "<table" not in response.text
    assert 'href="/-/secrets/EXAMPLE_SECRET"' in response.text
    assert 'id="saved-secrets"' in response.text
    assert 'id="unset-secrets"' not in response.text
    assert "new-note" in response.text
    assert "new-secret-value" not in response.text
    assert "Version 1" in response.text
    assert rows[0]["updated_at"] in response.text

    if hasattr(ds, "actors_from_ids"):
        assert "by ADMIN" in response.text
    else:
        # Pre 1.0, so can't use that mechanism
        assert "by admin" in response.text

    # Now let's edit it
    edit_response = await ds.client.get("/-/secrets/EXAMPLE_SECRET", cookies=cookies)
    assert 'type="submit" value="Update secret"' in edit_response.text
    assert 'value="new-note"' in edit_response.text
    assert "new-secret-value" not in edit_response.text
    assert not re.search(r"<textarea [^>]*required", edit_response.text)
    post_response2 = await ds.client.post(
        "/-/secrets/EXAMPLE_SECRET",
        cookies=cookies,
        data={"secret": "updated-secret-value", "note": "", "csrftoken": csrftoken},
    )
    assert post_response2.status_code == 302
    assert post_response2.headers["Location"] == "/-/secrets"
    secrets2 = await internal_db.execute("select * from datasette_secrets")
    rows2 = [dict(r) for r in secrets2.rows]
    assert len(rows2) == 2
    # Should be version 1 and version 2
    versions = {row["version"] for row in rows2}
    assert versions == {1, 2}
    # Version 2 should be the latest
    latest = [row for row in rows2 if row["version"] == 2][0]
    assert latest == {
        "id": 2,
        "name": "EXAMPLE_SECRET",
        "note": "",
        "version": 2,
        "encrypted": ANY,
        "encryption_key_name": "default",
        "created_at": ANY,
        "created_by": "admin",
        "updated_at": ANY,
        "updated_by": "admin",
        "deleted_at": None,
        "deleted_by": None,
        "last_used_at": None,
        "last_used_by": None,
    }


@pytest.mark.asyncio
async def test_get_secret(ds, monkeypatch):
    # First set it manually
    cookies = {"ds_actor": actor_cookie(ds, {"id": "admin"})}
    get_response = await ds.client.get("/-/secrets/EXAMPLE_SECRET", cookies=cookies)
    csrftoken = get_response.cookies.get("ds_csrftoken", "")
    cookies.update(get_response.cookies)
    db = get_internal_database(ds)
    # Reset state
    await db.execute_write(
        "update datasette_secrets set last_used_at = null, last_used_by = null"
    )
    post_response = await ds.client.post(
        "/-/secrets/EXAMPLE_SECRET",
        cookies=cookies,
        data={
            "secret": "manually-set-secret",
            "note": "new-note",
            "csrftoken": csrftoken,
        },
    )
    assert post_response.status_code == 302

    assert await get_secret(ds, "EXAMPLE_SECRET", "actor") == "manually-set-secret"

    # Should have updated last_used_at and last_used_by
    secret = (
        await db.execute(
            "select * from datasette_secrets where name = ? order by version desc limit 1",
            ["EXAMPLE_SECRET"],
        )
    ).first()
    assert secret["last_used_by"] == "actor"
    assert secret["last_used_at"] is not None

    # Calling again without actor ID should set that to null
    assert await get_secret(ds, "EXAMPLE_SECRET") == "manually-set-secret"
    secret2 = (
        await db.execute(
            "select * from datasette_secrets where name = ? order by version desc limit 1",
            ["EXAMPLE_SECRET"],
        )
    ).first()
    assert secret2["last_used_by"] is None

    # Now over-ride with an environment variable
    monkeypatch.setenv("DATASETTE_SECRETS_EXAMPLE_SECRET", "from env")

    assert await get_secret(ds, "EXAMPLE_SECRET") == "from env"

    # And check that it's shown that way on the /-/secrets page
    response = await ds.client.get("/-/secrets", cookies=cookies)
    assert response.status_code == 200
    assert 'id="environment-secrets"' in response.text
    assert "An example secret" in response.text
    assert "<code>DATASETTE_SECRETS_EXAMPLE_SECRET</code>" in response.text
    assert 'href="/-/secrets/EXAMPLE_SECRET"' not in response.text
    assert "new-note" not in response.text
    assert "from env" not in response.text

    # Finally it should still work even if the datasette_secrets table is missing
    await db.execute_write("drop table datasette_secrets")
    monkeypatch.delenv("DATASETTE_SECRETS_EXAMPLE_SECRET")
    assert await get_secret(ds, "EXAMPLE_SECRET") is None


@pytest.mark.asyncio
async def test_if_not_configured(register_multiple_secrets):
    ds = Datasette()
    config = get_config(ds)
    assert config is None
    assert await get_secret(ds, "OPENAI_API_KEY") is None


@pytest.mark.asyncio
async def test_secret_index_page(ds, register_multiple_secrets):
    response = await ds.client.get(
        "/-/secrets",
        cookies={
            "ds_actor": actor_cookie(ds, {"id": "admin"}),
        },
    )
    assert response.status_code == 200
    assert "generate-encryption-key" not in response.text
    assert 'id="unset-secrets"' in response.text
    assert 'id="saved-secrets"' not in response.text
    assert 'id="environment-secrets"' not in response.text
    for name in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENCAGE_API_KEY",
        "EXAMPLE_SECRET",
    ):
        assert response.text.count(f'href="/-/secrets/{name}"') == 1
    assert "Just a description but should be ignored" not in response.text
    assert (
        'href="https://platform.openai.com/api-keys">Get an OpenAI API key</a>'
        in response.text
    )
    assert "A key for Anthropic&#39;s API" in response.text
    assert "The OpenCage Geocoder" in response.text
    assert (
        'href="https://opencagedata.com/dashboard">Get an OpenCage API key</a>'
        in response.text
    )
    assert "An example secret" in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("plugin_config", [{}, {"database": "missing"}])
async def test_secret_index_without_encryption_key(
    plugin_config, register_multiple_secrets, monkeypatch
):
    monkeypatch.setenv("DATASETTE_SECRETS_OPENAI_API_KEY", "example-environment-value")
    monkeypatch.delenv("DATASETTE_SECRETS_ANTHROPIC_API_KEY", raising=False)
    ds = Datasette(
        plugin_config={"datasette-secrets": plugin_config},
        permissions={"manage-secrets": {"id": "admin"}},
    )
    assert (await ds.client.get("/-/secrets")).status_code == 403
    cookies = {"ds_actor": actor_cookie(ds, {"id": "admin"})}
    response = await ds.client.get("/-/secrets", cookies=cookies)
    assert response.status_code == 200
    assert "encryption-key" in response.text
    assert "datasette secrets generate-encryption-key" in response.text
    assert 'id="environment-secrets"' in response.text
    assert "DATASETTE_SECRETS_OPENAI_API_KEY" in response.text
    assert "example-environment-value" not in response.text
    assert 'id="unset-secrets"' in response.text
    assert "DATASETTE_SECRETS_ANTHROPIC_API_KEY" in response.text
    assert 'href="/-/secrets/ANTHROPIC_API_KEY"' not in response.text
    assert 'id="saved-secrets"' not in response.text
    assert "datasette_secrets" not in await get_internal_database(ds).table_names()
