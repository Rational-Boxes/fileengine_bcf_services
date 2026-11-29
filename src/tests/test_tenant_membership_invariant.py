# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""The tenant-membership invariant at this service's bearer door.

The tenant here comes from the token's own claim, never from a header, so this
door was never tenant-switchable. The roles were the problem: the bridge mints
`roles` as a {tenant: [roles]} map, and `list()` over a map returns its keys —
so the caller held the NAMES OF THEIR TENANTS as role names.
"""
from bcf_service.auth import identity_from_claims


def test_roles_are_the_roles_held_in_the_tokens_tenant():
    claims = {"sub": "alice", "tenant": "alpha",
              "roles": {"alpha": ["users", "administrators"], "beta": ["users"]}}
    ident = identity_from_claims(claims)
    assert ident.user == "alice" and ident.tenant == "alpha"
    # Pre-fix: ["alpha", "beta"] — the tenant names, as if they were roles.
    assert ident.roles == ["users", "administrators"]


def test_a_token_that_does_not_attest_its_own_tenant_is_refused():
    """`current_identity` turns an empty user into a 401."""
    claims = {"sub": "alice", "tenant": "gamma", "roles": {"alpha": ["users"]}}
    assert identity_from_claims(claims).user == ""


def test_membership_with_no_roles_is_still_membership():
    claims = {"sub": "alice", "tenant": "alpha", "roles": {"alpha": []}}
    ident = identity_from_claims(claims)
    assert ident.user == "alice" and ident.roles == []


def test_oauth_style_list_roles_are_untouched():
    """Not a bridge session: membership is not asserted here."""
    ident = identity_from_claims({"sub": "alice", "tenant": "alpha",
                                  "roles": ["viewer"]})
    assert ident.user == "alice" and ident.roles == ["viewer"]


def test_a_single_string_role_still_becomes_a_list():
    ident = identity_from_claims({"sub": "alice", "roles": "viewer"},
                                 default_tenant="d")
    assert ident.roles == ["viewer"] and ident.tenant == "d"


def test_the_user_claim_still_stands_in_for_sub():
    ident = identity_from_claims({"user": "svc", "tenant": "alpha"})
    assert ident.user == "svc" and ident.roles == []


def test_a_token_with_no_subject_is_refused():
    assert identity_from_claims({"tenant": "alpha", "roles": {"alpha": []}}).user == ""


# --- reserved names and admin-ness (S1 / S12) --------------------------------

def test_a_bridge_sessions_administrators_is_an_admin():
    """The bridge mints the GROUP name; it maps to tenant_admin, never
    system_admin, so admin-ness must not depend on either being in the token."""
    claims = {"sub": "alice", "tenant": "alpha", "roles": {"alpha": ["administrators"]}}
    assert identity_from_claims(claims).is_admin


def test_reserved_names_in_a_bridge_session_confer_nothing():
    claims = {"sub": "alice", "tenant": "alpha",
              "roles": {"alpha": ["users", "system_admin", "tenant_admin"]}}
    ident = identity_from_claims(claims)
    assert ident.roles == ["users"] and not ident.is_admin


def test_reserved_names_in_an_oauth_list_confer_nothing():
    """OAuth tokens carry a plain list; a tenant-made `system_admin` group (or
    one minted before the S12 fix) must not reach this door either."""
    ident = identity_from_claims({"sub": "alice", "tenant": "alpha",
                                  "roles": ["viewer", "system_admin", "System_Owner"]})
    assert ident.roles == ["viewer"] and not ident.is_admin
    assert identity_from_claims({"sub": "a", "roles": "system_admin"}).roles == []


def test_an_oauth_administrator_is_still_an_admin():
    ident = identity_from_claims({"sub": "alice", "tenant": "alpha",
                                  "roles": ["administrators", "tenant_admin"]})
    assert ident.is_admin and "tenant_admin" not in ident.roles
