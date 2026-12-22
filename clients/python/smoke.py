"""The generated client against a running server.

With the tenant's own admin token: a pull feed of the tenant. With the server's admin token: a space with a member
added, and both listed. Then the feed's events of that space are leased and acknowledged, and the tenant's token is
refused another tenant.

TEISYNC_URL, TEISYNC_ADMIN_TOKEN, TEISYNC_TENANT_ADMIN_TOKEN and TEISYNC_TENANT name the server, its admin token, the
tenant's own admin token and that tenant.
"""

import os
import time

from teisync_client import AuthenticatedClient
from teisync_client.api.admin_events import ack_events, delete_event_feed, lease_events, put_event_feed
from teisync_client.api.admin_spaces import create_space, list_members, list_spaces, set_members
from teisync_client.models import EventAck, EventFeedKind, EventFeedPut, EventLease, MembersSet, MemberSet, NewSpace

tenant = os.environ["TEISYNC_TENANT"]
client = AuthenticatedClient(base_url=os.environ["TEISYNC_URL"], token=os.environ["TEISYNC_ADMIN_TOKEN"])
own = AuthenticatedClient(base_url=os.environ["TEISYNC_URL"], token=os.environ["TEISYNC_TENANT_ADMIN_TOKEN"])

# The tenant's token makes pull feeds of its own tenant: one leaves `tenant` out.
feed = f"smoke-py-{time.time_ns()}"
made = put_event_feed.sync_detailed(feed, client=own, body=EventFeedPut(kind=EventFeedKind.PULL))
assert made.status_code == 201 and made.parsed.tenant == tenant, made.content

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

# The space's events reach the feed shortly after; lease them (a few tries) and acknowledge them.
events = []
for _ in range(50):
    leased = lease_events.sync_detailed(feed, client=own, body=EventLease(limit=100, lease_secs=30))
    assert leased.status_code == 200, leased.content
    events = leased.parsed.events
    if events:
        break
    time.sleep(0.1)
assert events and all(e.tenant == tenant for e in events), events
acked = ack_events.sync_detailed(feed, client=own, body=EventAck(events=[e.pos for e in events]))
assert acked.status_code == 200, acked.content

elsewhere = list_spaces.sync_detailed(client=own, tenant="0193a1b2-0000-7000-8000-0000000000ff")
assert elsewhere.status_code == 403, elsewhere.content

gone = delete_event_feed.sync_detailed(feed, client=own)
assert 200 <= gone.status_code < 300, gone.content

print(f"python client: space {space} made, {len(page.members)} members listed, {len(events)} events leased")
