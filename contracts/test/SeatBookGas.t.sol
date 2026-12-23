// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Vm} from "forge-std/Vm.sol";
import {SeatBook} from "../src/SeatBook.sol";
import {SeatBookKit} from "./SeatBookKit.sol";

/// MEASURES GAS, asserts nothing about the contract's rules except a loose ceiling. One line a measurement, read with
/// `npm run contracts:gas` (FOUNDRY_PROFILE=gas; lines start with GAS).
/// A call that changes the book is a transaction of its own (the profile's `isolate`), and its number is what the
/// sender pays: the 21,000 and the calldata included. Without `isolate` a whole test is one transaction, and a slot an
/// earlier call wrote is priced as already written (100 for a write that costs 2,900 in a new transaction): a buy
/// after its reservation then reads low by about 2,800 x (seats + 2), and `vm.cool` does not change that. So under any
/// other profile these tests are skipped, and say so.
/// Checked against Base Sepolia receipts of 2026-12 (buy after reserving, not the event's first sale): 1, 2 and 4
/// seats used 72,575, 88,883 and 121,433 gas there, as here; a signature with more or fewer zero bytes moves a row by
/// 12 gas a byte. The P-256 check is priced by the EVM it runs on: 6,900 here and there (EIP-7951); a chain with
/// RIP-7212's price pays 3,450.
/// The rows of the views are the call alone, storage cold: a view is asked by eth_call and pays nothing.
contract SeatBookGasTest is SeatBookKit {
    bytes32 internal ev;

    function setUp() public {
        if (keccak256(bytes(vm.envOr("FOUNDRY_PROFILE", string("default")))) != keccak256("gas")) {
            vm.skip(true, "gas is measured a transaction at a time: run npm run contracts:gas (FOUNDRY_PROFILE=gas)");
        }
        _kitSetUp();
        ev = _register(bytes32("gas"), 1000, WINDOW, NOTICE, 255);
    }

    function _row(string memory name, uint256 gas, uint256 data) internal {
        emit log_string(string.concat("GAS | ", name, " | ", vm.toString(gas), " | ", data == 0 ? "-" : vm.toString(data)));
        assertLt(gas, 20_000_000, "a loose ceiling");
    }

    function _used() internal view returns (uint256) {
        return vm.lastCallGas().gasTotalUsed;
    }

    function test_gas_register() public {
        book.register(bytes32("another"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 1000, WINDOW, NOTICE, 255);
        _row("register", _used(), abi.encodeCall(SeatBook.register, (bytes32("another"), vm.addr(PAY), vm.addr(PASS), ORGANISER, 1000, WINDOW, NOTICE, 255)).length);
    }

    function _reserveRow(uint256 n, uint256 pk, bytes32 e) internal {
        uint32[] memory seats = _run(uint32(pk % 100) * 8, n);
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(e, pk, seats, PASS);
        book.reserve(e, seats, k, passes, FAR);
        _row(string.concat("reserve ", vm.toString(n), " seat(s)"), _used(), abi.encodeCall(SeatBook.reserve, (e, seats, k, passes, FAR)).length);
    }

    function test_gas_reserve_1_2_4_8() public {
        uint256[4] memory ns = [uint256(1), 2, 4, 8];
        for (uint256 i = 0; i < 4; i++) _reserveRow(ns[i], 7100 + i, ev);
    }

    function _buyRow(uint256 n, uint256 pk, bytes32 e, bool reserved, uint32 from) internal {
        uint32[] memory seats = _run(from, n);
        if (reserved) _reserve(e, pk, seats);
        SeatBook.Purchase memory p = _purchase(e, pk, seats, PAY);
        SeatBook.Key memory k = _buyKey(e, pk, p);
        (uint48 before,) = book.headOf(e);
        book.buy(e, p, k);
        _row(
            string.concat("buy ", vm.toString(n), " seat(s), ", reserved ? "after reserving" : "no reservation", ", event had ", vm.toString(before), " sales"),
            _used(),
            abi.encodeCall(SeatBook.buy, (e, p, k)).length
        );
    }

    function test_gas_buy_1_2_4_8_no_reservation_the_first_sale_then_later_ones() public {
        // the event's very first sale is the first row; the rows after it are LATER sales of the same event
        _buyRow(1, 7200, ev, false, 0);
        _buyRow(1, 7201, ev, false, 10);
        _buyRow(2, 7202, ev, false, 20);
        _buyRow(4, 7203, ev, false, 30);
        _buyRow(8, 7204, ev, false, 40);
    }

    function test_gas_buy_1_2_4_8_after_reserving_the_events_first_sale_is_not_among_these() public {
        _buyRow(1, 7300, ev, false, 900); // one earlier sale, so the head is already set (not measured as a row of this test)
        _buyRow(1, 7301, ev, true, 100);
        _buyRow(2, 7302, ev, true, 110);
        _buyRow(4, 7303, ev, true, 120);
        _buyRow(8, 7304, ev, true, 130);
    }

    function test_gas_the_first_sale_of_a_fresh_event_with_a_reservation() public {
        bytes32 e = _register(bytes32("fresh"), 1000, WINDOW, NOTICE, 255);
        _buyRow(1, 7400, e, true, 5);
    }

    function test_gas_the_largest_group_255() public {
        _reserveRow(255, 7500, ev);
        _buyRow(255, 7501, ev, false, 300); // 300..554, no reservation
        _buyRow(255, 7502, ev, true, 600); // 600..854, after reserving them
    }

    function test_gas_the_controller_calls() public {
        vm.startPrank(ORGANISER);
        book.closeSales(ev);
        _row("closeSales", _used(), abi.encodeCall(SeatBook.closeSales, (ev)).length);
        book.proposeWitnesses(ev, vm.addr(PAY2), vm.addr(PASS2));
        _row("proposeWitnesses (no proposal before)", _used(), abi.encodeCall(SeatBook.proposeWitnesses, (ev, vm.addr(PAY2), vm.addr(PASS2))).length);
        book.proposeWitnesses(ev, vm.addr(PAY3), vm.addr(PASS3));
        _row("proposeWitnesses (replacing a proposal)", _used(), 0);
        vm.stopPrank();
        vm.warp(block.timestamp + NOTICE + 1);
        book.replaceWitnesses(ev);
        _row("replaceWitnesses", _used(), abi.encodeCall(SeatBook.replaceWitnesses, (ev)).length);
        vm.startPrank(ORGANISER);
        book.proposeWitnesses(ev, vm.addr(PAY), vm.addr(PASS));
        book.withdrawProposal(ev);
        _row("withdrawProposal", _used(), 0);
        book.proposeWitnesses(ev, vm.addr(PAY), vm.addr(PASS));
        book.closeSales(ev);
        _row("closeSales (withdrawing a proposal)", _used(), 0);
        vm.stopPrank();
    }

    function test_gas_the_views_over_1000_seats() public {
        _buyRow(8, 7600, ev, false, 0);
        vm.cool(address(book));
        book.seatMap(ev, 0, 1000);
        _row("seatMap of 1000 seats (8 sold)", _used(), 0);
        vm.cool(address(book));
        book.soldBlocks(ev, 0, 1000);
        _row("soldBlocks of 1000 seats (8 sold)", _used(), 0);
        vm.cool(address(book));
        book.seatMap(ev, 0, 1);
        _row("seatMap of 1 seat", _used(), 0);
        vm.cool(address(book));
        book.headOf(ev);
        _row("headOf", _used(), 0);
    }

    /// What forge charges for one P-256 check (the call to 0x100 alone, address warm as precompiles are).
    function test_gas_one_p256_check_in_forge() public {
        bytes32 d = sha256("probe");
        (uint256 x, uint256 y) = vm.publicKeyP256(7700);
        (bytes32 r, bytes32 s) = vm.signP256(7700, d);
        bytes memory input = abi.encode(d, r, s, x, y);
        uint256 before = gasleft();
        (bool ok, bytes memory out) = address(0x100).staticcall(input);
        uint256 spent = before - gasleft();
        assertTrue(ok && abi.decode(out, (uint256)) == 1);
        _row("one P-256 check, gasleft difference around the staticcall (includes the call's own overhead)", spent, 0);
        (ok,) = address(0x100).staticcall(input);
        _row("one P-256 check, lastCallGas of the same call", _used(), 0);
    }

    /// The rows are whole transactions: a buy straight after its reservation costs what one costs on a chain, where the
    /// reservation was an earlier transaction. Measured inside one transaction it would read about 36,000.
    function test_gas_a_buy_after_its_reservation_is_priced_as_its_own_transaction() public {
        _buyRow(1, 7800, ev, false, 900);
        uint32[] memory seats = _run(800, 1);
        _reserve(ev, 7801, seats);
        SeatBook.Purchase memory p = _purchase(ev, 7801, seats, PAY);
        SeatBook.Key memory k = _buyKey(ev, 7801, p);
        book.buy(ev, p, k);
        assertApproxEqAbs(_used(), 72_575, 500, "the receipts of Base Sepolia");
    }
}
