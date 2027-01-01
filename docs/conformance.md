<!-- `just conformance` generates this file. Do not edit it. -->

# Conformance

The cases in `tests/interop/test_conformance.py` follow the draft 0.2 of the [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/). Each provider runs them on a private bus. This page lists each case that does not pass.

- `choice`: the draft leaves it open, and the providers differ.
- `fault of the other`: the draft says something else.
- `fault of Cifra`: the draft has it, and Cifra does not.

| Provider | Cases | Cases that pass |
| --- | --- | --- |
| Cifra | 42 | 42 |
| gnome-keyring 50.0 | 31 | 21 |
| oo7 0.6.0 | 31 | 16 |

## gnome-keyring

| Case | Result | Class | Reason |
| --- | --- | --- | --- |
| `ServiceTest.test_set_alias_is_refused` | no error | fault of Cifra | The draft has `SetAlias`, and Cifra refuses it. Version 1 of the format stores no alias. Backlog: a stored alias with version 2. |
| `ServiceTest.test_the_end_of_a_collection_is_refused` | no error | fault of Cifra | The draft has `Collection.Delete`, and Cifra refuses it. One call of any client would remove each password. Backlog: a deletion that keeps the file and has a way back. |
| `ServiceTest.test_the_session_collection_stays_open` | another answer | choice | This provider locks the collection `session`. In Cifra it stays open, because no password opens it again. |
| `CollectionTest.test_properties` | another answer | fault of the other | `Modified` of the collection is 0 after a new item. The draft has the time of the last change there. |
| `CollectionTest.test_replace_keeps_an_item_with_more_attributes` | another answer | choice | The call replaces an item that has the given attributes and more of them. In Cifra, only the same set of attributes is a match, so the other item keeps its secret. |
| `ItemTest.test_delete_removes_only_the_item` | error `UnknownMethod` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `ItemTest.test_properties` | another answer | choice | The provider adds the attribute `xdg:schema` to the attributes of the client. |
| `ItemTest.test_set_secret` | another answer | fault of the other | The provider returns `text/plain` in place of the content type that the client stored. |
| `SessionTest.test_dh_edges`, the key 0 | error `Failed` | choice | The provider refuses the key too. The draft names no error for it. |
| `SessionTest.test_dh_edges`, the key 1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p-1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p+1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `HostileInputTest.test_hostile_input`, an unknown item | error `UnknownMethod` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `HostileInputTest.test_hostile_input`, an unknown collection | error `UnknownMethod` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `HostileInputTest.test_hostile_input`, a short IV | no error | fault of the other | The draft has an IV of 16 bytes. The provider takes 15 bytes, and stores another secret than the client sent. |
| `HostileInputTest.test_hostile_input` | another answer | fault of the other | The secret is not the stored one, because the call with the short IV changed it. |

## oo7

| Case | Result | Class | Reason |
| --- | --- | --- | --- |
| `ServiceTest.test_open_session` | another answer | fault of the other | The output of the algorithm `plain` is an empty string in the draft. The provider returns an empty array of bytes. |
| `ServiceTest.test_open_session_refuses_an_unknown_algorithm` | error `Error` | fault of the other | The draft has the error `org.freedesktop.DBus.Error.NotSupported` for an unknown algorithm. |
| `ServiceTest.test_search_items` | another answer | fault of the other | After a lock, `SearchItems` finds no item. The draft has a second list for the locked ones. |
| `ServiceTest.test_set_alias_is_refused` | no error | fault of Cifra | The draft has `SetAlias`, and Cifra refuses it. Version 1 of the format stores no alias. Backlog: a stored alias with version 2. |
| `ServiceTest.test_the_end_of_a_collection_is_refused` | no error | fault of Cifra | The draft has `Collection.Delete`, and Cifra refuses it. One call of any client would remove each password. Backlog: a deletion that keeps the file and has a way back. |
| `ServiceTest.test_the_session_collection_stays_open` | another answer | choice | This provider locks the collection `session`. In Cifra it stays open, because no password opens it again. |
| `CollectionTest.test_a_locked_collection_refuses_a_change` | another answer | choice | `CreateItem` returns a prompt, which the draft permits. Cifra returns the error `IsLocked`. |
| `CollectionTest.test_replace_keeps_an_item_with_more_attributes` | error `UnknownObject` | choice | The call replaces an item that has the given attributes and more of them. In Cifra, only the same set of attributes is a match, so the other item keeps its secret. |
| `CollectionTest.test_replace_takes_the_item_with_the_same_attributes` | another answer | choice | The new item has another path than the one that it replaces. In Cifra the path stays. |
| `CollectionTest.test_the_newest_item_comes_first` | another answer | choice | The draft names no order. The provider does not sort by time. Cifra gives the newest item first, as gnome-keyring does, because `secret-tool lookup` takes the first one. |
| `ItemTest.test_a_locked_item_refuses_each_access` | no error | choice | `Delete` returns a prompt, which the draft permits. Cifra returns the error `IsLocked`. |
| `ItemTest.test_delete_removes_only_the_item` | error `UnknownObject` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `ItemTest.test_properties` | another answer | choice | The provider adds the attribute `xdg:content-type` to the attributes of the client. |
| `SessionTest.test_dh_edges`, the key 0 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key 1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p-1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `SessionTest.test_dh_edges`, the key p+1 | no error | choice | The draft does not ask for a check of the key. With this key, each process that reads the bus knows the shared secret. |
| `HostileInputTest.test_hostile_input`, an unknown item | error `UnknownObject` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `HostileInputTest.test_hostile_input`, an unknown collection | error `UnknownObject` | choice | The draft names the error `NoSuchObject` and gives it to no call. The provider answers the error of D-Bus. |
| `HostileInputTest.test_hostile_input`, a session of another client | no error | fault of the other | The draft binds a session to the connection of its client. The provider takes the session from another client. |
| `HostileInputTest.test_hostile_input`, a short IV | no answer | fault of the other | The call gets no answer in 5 seconds. A client without a time limit waits for good. |
| `HostileInputTest.test_hostile_input`, no IV | no answer | fault of the other | The call gets no answer in 5 seconds. A client without a time limit waits for good. |
| `HostileInputTest.test_hostile_input`, a cut block | error `Error` | choice | The provider refuses the secret too. The draft names no error for it. |
| `HostileInputTest.test_hostile_input`, no block | error `Error` | choice | The provider refuses the secret too. The draft names no error for it. |
| `HostileInputTest.test_hostile_input`, a padding fault | error `Error` | choice | The provider refuses the secret too. The draft names no error for it. |
| `HostileInputTest.test_hostile_input`, a parameter in a plain session | no error | choice | The parameter of the algorithm `plain` is empty in the draft. The provider ignores a parameter, and Cifra refuses it. |

## The cases for Cifra alone

| Case | Reason |
| --- | --- |
| `ServiceTest.test_a_new_collection_is_refused` | Fault of Cifra: the draft has new collections, and Cifra refuses them. Backlog: new collections with one lock for all. Another provider asks its own dialog here, so its answer depends on the time. |
| `ServiceTest.test_create_collection_returns_the_one_with_the_alias` | Another provider asks its own dialog here, so its answer depends on the time. |
| `ServiceTest.test_create_collection_sets_the_label_of_the_one_with_the_alias` | Another provider asks its own dialog here, so its answer depends on the time. |
| `LimitsTest.test_an_item_above_a_limit_is_refused` | The draft names no limits. These are the ones of our store. |
| `LimitsTest.test_the_memory_has_an_end` | The draft names no limits. These are the ones of our store. |
| `SessionTest.test_a_client_has_a_limit_of_sessions` | The draft names no limit of the sessions. |
| `PromptTest.test_a_prompt_belongs_to_its_client` | Another provider asks its own dialog here, so its answer depends on the time. |
| `PromptTest.test_dismiss` | Another provider asks its own dialog here, so its answer depends on the time. |
| `NameTakenTest.test_name_taken` | The draft names no exit status. |
| `NameTakenTest.test_the_status_without_a_reader_of_the_errors` | The draft names no exit status. |
| `LoginBusTest.test_login_bus_refused` | The guard of ADR 0008 is ours. |
