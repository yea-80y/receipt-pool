// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {Test, console} from "forge-std/Test.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {KeyStore} from "../src/KeyStore.sol";
import {DataCode} from "../src/DataCode.sol";

/// @dev Terms in storage, for the measurement only: the registry keeps terms as code.
contract StorageTerms {
    mapping(uint256 => bytes) private t;

    function put(uint256 k, bytes calldata d) external {
        t[k] = d;
    }

    function get(uint256 k) external view returns (bytes memory) {
        return t[k];
    }
}

contract CodeTerms {
    function put(bytes calldata d) external returns (address) {
        return DataCode.write(d);
    }

    function get(address p) external view returns (bytes memory) {
        return DataCode.read(p);
    }
}

/// @dev An account that sends several calls in one transaction, as a smart account's batch does.
contract BatchAccount {
    function setUpEvent(Registry r, KeyStore s, address key, bytes32 salt, uint32 n, bytes32 root, bytes calldata terms, bytes calldata note)
        external
        returns (bytes32 eventKey)
    {
        r.setKey(key);
        eventKey = r.register(salt, n, root, terms);
        s.keep(eventKey, note);
    }
}

contract RegistryTest is Test {
    Stream stream;
    Registry reg;
    KeyStore store;
    address account = makeAddr("account");
    address issuer = makeAddr("issuer");
    address poster = makeAddr("poster");

    function setUp() public {
        stream = new Stream();
        reg = new Registry(stream);
        store = new KeyStore(reg);
        vm.prank(account);
        reg.setKey(issuer);
    }

    function filled(uint256 len, bytes32 seed) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) b[i] = bytes1(uint8(uint256(keccak256(abi.encode(seed, i / 32))) >> (8 * (i % 32))));
    }

    function postOne() internal {
        vm.prank(poster, poster);
        stream.post(new bytes(4000), type(uint48).max);
    }

    function register(bytes32 salt, bytes memory terms) internal returns (bytes32) {
        vm.prank(account);
        return reg.register(salt, 8, keccak256("root"), terms);
    }

    // ---- the event key and its binding to the account

    function test_eventKeyVector() public {
        string memory j = vm.readFile("../vectors/derivations.json");
        address at = vm.parseJsonAddress(j, ".context.registry");
        address who = vm.parseJsonAddress(j, ".context.account");
        assertEq(block.chainid, vm.parseJsonUint(j, ".context.chainId"));
        deployCodeTo("Registry.sol:Registry", abi.encode(address(stream)), at);
        Registry r = Registry(at);
        vm.startPrank(who);
        r.setKey(issuer);
        bytes32 ek = r.register(vm.parseJsonBytes32(j, ".context.salt"), uint32(vm.parseJsonUint(j, ".N")), vm.parseJsonBytes32(j, ".root"), "");
        vm.stopPrank();
        assertEq(ek, vm.parseJsonBytes32(j, ".eventKey"));
    }

    function test_sameSaltOtherAccountIsAnotherEvent() public {
        bytes32 a = register(bytes32(uint256(1)), "x");
        address other = makeAddr("other");
        vm.startPrank(other);
        reg.setKey(issuer);
        bytes32 b = reg.register(bytes32(uint256(1)), 8, keccak256("root"), "x");
        vm.stopPrank();
        assertTrue(a != b);
        (address accA,,,,,) = reg.eventOf(a);
        (address accB,,,,,) = reg.eventOf(b);
        assertEq(accA, account);
        assertEq(accB, other);
    }

    // ---- register

    function test_registerRules() public {
        address nokey = makeAddr("nokey");
        vm.prank(nokey);
        vm.expectRevert(Registry.NoKey.selector);
        reg.register(bytes32(0), 8, bytes32(0), "");

        vm.prank(account);
        vm.expectRevert(Registry.ZeroSlots.selector);
        reg.register(bytes32(0), 0, bytes32(0), "");

        vm.prank(account);
        vm.expectRevert(Registry.TermsTooLong.selector);
        reg.register(bytes32(0), 8, bytes32(0), new bytes(8193));

        bytes32 ek = register(bytes32(0), new bytes(8192));
        vm.prank(account);
        vm.expectRevert(Registry.EventExists.selector);
        reg.register(bytes32(0), 8, bytes32(0), "");

        (address acc, uint32 n, bytes32 root, bool cancelled, uint256 cfb, uint256 vc) = reg.eventOf(ek);
        assertEq(acc, account);
        assertEq(n, 8);
        assertEq(root, keccak256("root"));
        assertFalse(cancelled);
        assertEq(cfb, 0);
        assertEq(vc, 1);
    }

    function test_unknownEventReadsEmpty() public view {
        (address acc,,,, , uint256 vc) = reg.eventOf(keccak256("nothing"));
        assertEq(acc, address(0));
        assertEq(vc, 0);
    }

    function testFuzz_termsReadBackExactly(bytes32 seed, uint16 len) public {
        bytes memory terms = filled(uint256(len) % 8193, seed);
        postOne();
        postOne();
        vm.warp(1_850_000_000);
        bytes32 ek = register(seed, terms);
        (bytes memory got, uint256 fromBatch, uint256 time) = reg.version(ek, 0);
        assertEq(got, terms);
        assertEq(fromBatch, 2);
        assertEq(time, 1_850_000_000);
    }

    function test_termsCodeStartsWithStop() public {
        address pointer = vm.computeCreateAddress(address(reg), vm.getNonce(address(reg)));
        register(bytes32(0), hex"aabbcc");
        assertEq(pointer.code, hex"00aabbcc");
        (bool ok, bytes memory ret) = pointer.call(hex"12345678");
        assertTrue(ok);
        assertEq(ret.length, 0);
    }

    // ---- update, cancel, keys

    function test_updateAndCancel() public {
        bytes32 ek = register(bytes32(0), "v0");
        postOne();
        vm.prank(account);
        reg.update(ek, "v1");
        postOne();
        postOne();
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(Registry.NotAccount.selector);
        reg.update(ek, "v2");
        vm.prank(account);
        vm.expectRevert(Registry.TermsTooLong.selector);
        reg.update(ek, new bytes(8193));

        vm.prank(makeAddr("stranger"));
        vm.expectRevert(Registry.NotAccount.selector);
        reg.cancel(ek);
        vm.prank(account);
        reg.cancel(ek);
        vm.prank(account);
        vm.expectRevert(Registry.EventCancelled.selector);
        reg.cancel(ek);
        vm.prank(account);
        vm.expectRevert(Registry.EventCancelled.selector);
        reg.update(ek, "v3");

        (,,, bool cancelled, uint256 cfb, uint256 vc) = reg.eventOf(ek);
        assertTrue(cancelled);
        assertEq(cfb, 3);
        assertEq(vc, 2);
        (bytes memory t1, uint256 f1,) = reg.version(ek, 1);
        assertEq(t1, "v1");
        assertEq(f1, 1);
        vm.expectRevert(Registry.OutOfRange.selector);
        reg.version(ek, 2);
        vm.prank(account);
        vm.expectRevert(Registry.NotAccount.selector);
        reg.update(keccak256("unknown"), "x");
    }

    function test_keys() public {
        vm.prank(account);
        vm.expectRevert(Registry.ZeroKey.selector);
        reg.setKey(address(0));
        postOne();
        address second = makeAddr("second");
        vm.prank(account);
        reg.setKey(second);
        assertEq(reg.keyCount(account), 2);
        (address k0, uint256 f0) = reg.keyAt(account, 0);
        (address k1, uint256 f1) = reg.keyAt(account, 1);
        assertEq(k0, issuer);
        assertEq(f0, 0);
        assertEq(k1, second);
        assertEq(f1, 1);
        vm.expectRevert(Registry.OutOfRange.selector);
        reg.keyAt(account, 2);
    }

    function testFuzz_fromBatchNeverDecreases(uint8 a, uint8 b) public {
        bytes32 ek = register(bytes32(0), "v0");
        for (uint256 i = 0; i < a % 5; i++) postOne();
        vm.prank(account);
        reg.update(ek, "v1");
        for (uint256 i = 0; i < b % 5; i++) postOne();
        vm.prank(account);
        reg.update(ek, "v2");
        (, uint256 f0,) = reg.version(ek, 0);
        (, uint256 f1,) = reg.version(ek, 1);
        (, uint256 f2,) = reg.version(ek, 2);
        assertLe(f0, f1);
        assertLe(f1, f2);
        assertEq(f2, stream.count());
    }

    // ---- a write that runs out of gas never leaves a version behind

    function test_outOfGasWriteNeverStoresAVersion() public {
        bytes memory terms = filled(8192, "big");
        bytes memory call_ = abi.encodeCall(Registry.register, (bytes32(uint256(7)), 8, bytes32(0), terms));
        uint256 snap = vm.snapshotState();
        vm.prank(account);
        (bool ok0,) = address(reg).call(call_);
        assertTrue(ok0);
        uint256 need = vm.lastCallGas().gasTotalUsed;
        vm.revertToState(snap);
        bytes32 ek = keccak256(abi.encode(keccak256("receipt-pool/v1/event-key"), block.chainid, address(reg), account, bytes32(uint256(7))));
        uint256 tried;
        uint256 passed;
        // The window where the CREATE starves while the caller keeps 1/64 of its gas sits below `need`.
        for (uint256 g = need - 200_000; g <= need + 20_000; g += 1_000) {
            vm.prank(account);
            (bool ok,) = address(reg).call{gas: g}(call_);
            tried++;
            (,,,,, uint256 vc) = reg.eventOf(ek);
            if (ok) {
                passed++;
                (bytes memory got,,) = reg.version(ek, vc - 1);
                assertEq(keccak256(got), keccak256(terms));
            }
            vm.revertToState(snap);
        }
        assertGt(tried, 100);
        assertGt(passed, 0);
        assertLt(passed, tried);
    }

    /// @dev The library on its own, where the caller has almost nothing left to do after the CREATE: a starved
    /// write must revert, never return address 0 or an empty contract.
    function test_starvedWriteReverts() public {
        CodeTerms ct = new CodeTerms();
        bytes memory d = filled(8192, "starve");
        bytes memory call_ = abi.encodeCall(CodeTerms.put, (d));
        uint256 snap = vm.snapshotState();
        (bool ok0,) = address(ct).call(call_);
        assertTrue(ok0);
        uint256 need = vm.lastCallGas().gasTotalUsed;
        vm.revertToState(snap);
        uint256 passed;
        // A CREATE needs about 1/64 more gas on hand than it uses, so the passing calls start near need + need / 64.
        for (uint256 g = need - 20_000; g <= need + need / 32; g += 500) {
            (bool ok, bytes memory ret) = address(ct).call{gas: g}(call_);
            if (ok) {
                passed++;
                address p = abi.decode(ret, (address));
                assertEq(p.code.length, d.length + 1);
            }
            vm.revertToState(snap);
        }
        assertGt(passed, 0);
    }

    // ---- measurements (logged; the numbers feed the deployment record)

    function test_measureTermsStorage() public {
        StorageTerms st = new StorageTerms();
        CodeTerms ct = new CodeTerms();
        uint256[2] memory sizes = [uint256(2048), 8192];
        for (uint256 i = 0; i < 2; i++) {
            bytes memory d = filled(sizes[i], "m");
            st.put(i, d);
            uint256 wS = vm.lastCallGas().gasTotalUsed;
            address p = ct.put(d);
            uint256 wC = vm.lastCallGas().gasTotalUsed;
            vm.cool(address(st));
            st.get(i);
            uint256 rS = vm.lastCallGas().gasTotalUsed;
            vm.cool(address(ct));
            vm.cool(p);
            ct.get(p);
            uint256 rC = vm.lastCallGas().gasTotalUsed;
            console.log("bytes", sizes[i]);
            console.log("  write: storage", wS, "code", wC);
            console.log("  read:  storage", rS, "code", rC);
            assertLt(wC, wS);
            assertLt(rC, rS);
        }
    }

    function test_measureWorstCaseSetup() public {
        BatchAccount acct = new BatchAccount();
        acct.setUpEvent(reg, store, issuer, bytes32(uint256(9)), 65536, keccak256("r"), filled(8192, "t"), filled(2048, "n"));
        uint256 used = vm.lastCallGas().gasTotalUsed;
        console.log("setKey + register (8 KB terms) + keep (2 KB note), one call:", used);
        assertLt(used, 3_000_000);
    }
}
