"""Names and trusted marks for addresses, kept on this PC (release 0.8, spec 5.2)."""

import json

import pytest

from services.address_book import MAX_ENTRIES, NAME_LENGTH, AddressBook


def test_a_name_and_a_trusted_mark_are_kept_across_restarts(tmp_path):
    path = tmp_path / "address-book.json"
    book = AddressBook(path)
    assert book.get("192.168.1.1") is None and book.all() == {}
    saved = book.set("192.168.1.1", "  Router  ", True)
    assert saved == {"name": "Router", "trusted": True}
    assert AddressBook(path).get("192.168.1.1") == {"name": "Router", "trusted": True}
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "192.168.1.1": {"name": "Router", "trusted": True}}
    assert not list(tmp_path.glob("*.tmp"))  # written through a temporary file, then replaced


def test_addresses_are_stored_in_one_spelling(tmp_path):
    book = AddressBook(tmp_path / "book.json")
    book.set("FE80:0:0:0:0:0:0:1%12", "Printer", False)
    assert book.get("fe80::1") == {"name": "Printer", "trusted": False}
    assert list(book.all()) == ["fe80::1"]


def test_an_empty_name_without_trust_forgets_the_address(tmp_path):
    book = AddressBook(tmp_path / "book.json")
    book.set("10.0.0.5", "NAS", False)
    assert book.set("10.0.0.5", "   ", False) is None
    assert book.get("10.0.0.5") is None
    assert book.set("10.0.0.6", "", True) == {"name": "", "trusted": True}  # trusted, unnamed
    book.forget("10.0.0.6")
    book.forget("10.0.0.7")  # forgetting an unknown address is fine
    assert book.all() == {}


@pytest.mark.parametrize(("address", "name", "message"), [
    ("not an address", "Router", "is not an IP address"),
    ("", "Router", "is not an IP address"),
    ("192.168.1.1", "x" * (NAME_LENGTH + 1), f"at most {NAME_LENGTH} characters"),
    ("192.168.1.1", "Router\nB", "letters, digits, spaces and punctuation"),
    ("192.168.1.1", "Bell\x07", "letters, digits, spaces and punctuation"),
])
def test_invalid_entries_are_refused_with_a_plain_reason(tmp_path, address, name, message):
    book = AddressBook(tmp_path / "book.json")
    with pytest.raises(ValueError, match=message):
        book.set(address, name, False)
    assert book.all() == {}


def test_inner_spaces_are_collapsed(tmp_path):
    book = AddressBook(tmp_path / "book.json")
    assert book.set("192.168.1.9", "Reception    PC", False) == {"name": "Reception PC",
                                                                 "trusted": False}


def test_the_book_has_a_limit(tmp_path):
    path = tmp_path / "book.json"
    path.write_text(json.dumps({f"10.0.{index // 250}.{index % 250 + 1}":
                                {"name": "x", "trusted": False} for index in range(MAX_ENTRIES)}),
                    encoding="utf-8")
    book = AddressBook(path)
    with pytest.raises(ValueError, match="full"):
        book.set("192.168.9.9", "One more", False)
    book.set("10.0.0.1", "Renamed", False)  # an existing entry can still change


def test_a_damaged_file_is_set_aside_not_lost(tmp_path):
    path = tmp_path / "book.json"
    path.write_text("{not json", encoding="utf-8")
    book = AddressBook(path)
    assert book.all() == {}
    assert (tmp_path / "book.json.bad").read_text(encoding="utf-8") == "{not json"
    book.set("192.168.1.1", "Router", False)
    assert AddressBook(path).get("192.168.1.1") == {"name": "Router", "trusted": False}


def test_entries_with_the_wrong_shape_are_skipped(tmp_path):
    path = tmp_path / "book.json"
    path.write_text(json.dumps({
        "192.168.1.1": {"name": "Router", "trusted": True},
        "nonsense": {"name": "x", "trusted": False},
        "192.168.1.2": {"name": 5, "trusted": False},
        "192.168.1.3": {"name": "Ok"},
        "192.168.1.4": "Laptop",
    }), encoding="utf-8")
    assert AddressBook(path).all() == {"192.168.1.1": {"name": "Router", "trusted": True}}
