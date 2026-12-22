"""The generated client against a running server: make a space, add a member, and list them.

TEISYNC_URL, TEISYNC_ADMIN_TOKEN and TEISYNC_TENANT name the server, its admin token and a configured tenant.
"""

import os

from teisync_client import AuthenticatedClient
from teisync_client.api.admin_spaces import create_space, list_members, set_members
from teisync_client.models import MembersSet, MemberSet, NewSpace

tenant = os.environ["TEISYNC_TENANT"]
client = AuthenticatedClient(base_url=os.environ["TEISYNC_URL"], token=os.environ["TEISYNC_ADMIN_TOKEN"])

created = create_space.sync_detailed(
    client=client,
    body=NewSpace(tenant=tenant, kind="notes", mode="readable", members=[MemberSet(subject="smoke-py-owner", role=1)]),
)
assert created.status_code == 201, created.content
space = created.parsed.id

added = set_members.sync_detailed(
    space, client=client, body=MembersSet(tenant=tenant, members=[MemberSet(subject="smoke-py-writer", role=2)])
)
assert added.status_code == 204, added.content

page = list_members.sync(space, client=client, tenant=tenant)
assert page is not None and len(page.members) == 2, page
assert {m.role for m in page.members} == {1, 2} and all(m.state == "active" for m in page.members), page

refused = list_members.sync_detailed("not-an-id", client=client, tenant=tenant)
assert refused.status_code == 400, refused.content

print(f"python client: space {space} made, {len(page.members)} members listed")
