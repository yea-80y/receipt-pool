// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";

contract KeyStoreTest is Test {
    Stream stream;
    Registry reg;
    KeyStore store;
    address account = makeAddr("account");
    bytes32 ek;

    function setUp() public {
        stream = new Stream();
        reg = new Registry(stream);
        store = new KeyStore(reg);
        vm.startPrank(account);
        reg.setKey(makeAddr("issuer"));
        ek = reg.register(bytes32(uint256(1)), 4, bytes32(0), "");
        vm.stopPrank();
    }

    function test_onlyTheEventsAccount() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(KeyStore.NotAccount.selector);
        store.keep(ek, hex"01");
        vm.prank(account);
        vm.expectRevert(KeyStore.NotAccount.selector);
        store.keep(keccak256("unknown"), hex"01");
        // address(0) is never an account, even as a caller.
        vm.prank(address(0));
        vm.expectRevert(KeyStore.NotAccount.selector);
        store.keep(keccak256("unknown"), hex"01");
    }

    function test_noteSizes() public {
        vm.startPrank(account);
        vm.expectRevert(KeyStore.BadNote.selector);
        store.keep(ek, "");
        vm.expectRevert(KeyStore.BadNote.selector);
        store.keep(ek, new bytes(2049));
        store.keep(ek, hex"01");
        store.keep(ek, new bytes(2048));
        vm.stopPrank();
        assertEq(store.noteCount(ek), 2);
    }

    function test_notesAndTheAccountsEventList() public {
        vm.warp(1_860_000_000);
        vm.startPrank(account);
        store.keep(ek, hex"01aa");
        store.keep(ek, hex"02bbcc");
        bytes32 ek2 = reg.register(bytes32(uint256(2)), 4, bytes32(0), "");
        bytes32 ek3 = reg.register(bytes32(uint256(3)), 4, bytes32(0), "");
        store.keep(ek3, hex"01");
        vm.stopPrank();
        // An event is listed once, at its first note; an event with no note is not listed.
        assertEq(store.eventCount(account), 2);
        assertEq(store.eventAt(account, 0), ek);
        assertEq(store.eventAt(account, 1), ek3);
        ek2;
        vm.expectRevert(KeyStore.OutOfRange.selector);
        store.eventAt(account, 2);
        (bytes memory n1, uint256 t1) = store.noteAt(ek, 1);
        assertEq(n1, hex"02bbcc");
        assertEq(t1, 1_860_000_000);
        vm.expectRevert(KeyStore.OutOfRange.selector);
        store.noteAt(ek, 2);
    }

    function test_cancelledEventKeepsNotes() public {
        vm.startPrank(account);
        reg.cancel(ek);
        store.keep(ek, hex"01");
        vm.stopPrank();
        assertEq(store.noteCount(ek), 1);
    }

    function testFuzz_noteReadsBack(bytes calldata note) public {
        vm.assume(note.length >= 1 && note.length <= 2048);
        vm.prank(account);
        store.keep(ek, note);
        (bytes memory got,) = store.noteAt(ek, 0);
        assertEq(got, note);
    }
}
