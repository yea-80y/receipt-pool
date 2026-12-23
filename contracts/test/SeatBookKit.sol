// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import {SeatBook} from "../src/SeatBook.sol";
import {Stream} from "../src/Stream.sol";
import {Registry} from "../src/Registry.sol";
import {SeatBookBase} from "./SeatBookBase.sol";

/// @dev The signing helpers of the seat book's extra suites (SeatBookMore.t.sol, SeatBookGas.t.sol): the book, two
/// witness pairs, and the digests written here from the contract's documented formulas, not from its code.
abstract contract SeatBookKit is SeatBookBase {
    SeatBook internal book;
    uint256 internal constant T0 = 1_800_000_000;
    uint48 internal constant FAR = type(uint48).max;
    uint32 internal constant WINDOW = 600;
    uint32 internal constant NOTICE = WINDOW + 15 minutes;
    address internal constant ORGANISER = address(0x0A11);
    /// The labels of the witnesses' messages before they became typed data: what a signature over the OLD digest used.
    bytes32 internal constant DOM_PASS = keccak256("receipt-pool/v1/sb-pass");
    bytes32 internal constant DOM_PAID = keccak256("receipt-pool/v1/sb-paid");
    bytes32 internal constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant SEAT_PASS = keccak256("SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)");
    bytes32 internal constant SEAT_PAID = keccak256("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)");
    bytes32 internal constant DOM_RESERVE = keccak256("receipt-pool/v1/sb-reserve");
    bytes32 internal constant DOM_BUY = keccak256("receipt-pool/v1/sb-buy");
    uint256 internal constant PAY = 0xA11CE; // the witnesses' secp256k1 test keys
    uint256 internal constant PASS = 0xB0B;
    uint256 internal constant PAY2 = 0xA11CE2;
    uint256 internal constant PASS2 = 0xB0B2;
    uint256 internal constant PAY3 = 0xA11CE3;
    uint256 internal constant PASS3 = 0xB0B3;
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _kitSetUp() internal {
        _needsP256();
        vm.warp(T0);
        book = new SeatBook(address(new Registry(new Stream())));
    }

    function _register(bytes32 salt, uint32 seats, uint32 window, uint32 notice, uint8 maxGroup) internal returns (bytes32) {
        return book.register(salt, vm.addr(PAY), vm.addr(PASS), ORGANISER, seats, window, notice, maxGroup);
    }

    function _sig(uint256 signer, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signer, digest);
        return abi.encodePacked(r, s, v);
    }

    function _kid(uint256 pk) internal pure returns (bytes32) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        return keccak256(abi.encode(x, y));
    }

    function _key(uint256 pk, bytes32 digest) internal pure returns (SeatBook.Key memory) {
        (uint256 x, uint256 y) = vm.publicKeyP256(pk);
        (bytes32 r, bytes32 s) = vm.signP256(pk, digest);
        return SeatBook.Key(bytes32(x), bytes32(y), r, s);
    }

    /// The book's EIP-712 domain separator, {"Receipt Pool", "1", chainId, at}, on the chain the test is on now.
    function _domainOf(address at) internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Receipt Pool"), keccak256("1"), block.chainid, at));
    }

    function _typedAt(address at, bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", _domainOf(at), structHash));
    }

    function _passDigest(bytes32 e, uint256 pk, uint256 i, uint48 until) internal view returns (bytes32) {
        return _typedAt(address(book), keccak256(abi.encode(SEAT_PASS, e, _kid(pk), i, until)));
    }

    function _passSig(uint256 signer, bytes32 e, uint256 pk, uint256 i, uint48 until) internal view returns (bytes memory) {
        return _sig(signer, _passDigest(e, pk, i, until));
    }

    function _paidDigest(bytes32 e, uint256 pk, uint32[] memory seats, uint48 until) internal view returns (bytes32) {
        return _typedAt(address(book), keccak256(abi.encode(SEAT_PAID, e, _kid(pk), keccak256(abi.encodePacked(seats)), until)));
    }

    function _paidSig(uint256 signer, bytes32 e, uint256 pk, uint32[] memory seats, uint48 until) internal view returns (bytes memory) {
        return _sig(signer, _paidDigest(e, pk, seats, until));
    }

    function _reserveDigest(bytes32 e, uint32[] memory seats) internal view returns (bytes32) {
        return sha256(abi.encode(DOM_RESERVE, block.chainid, address(book), e, keccak256(abi.encodePacked(seats))));
    }

    function _buyDigest(bytes32 e, SeatBook.Purchase memory p) internal view returns (bytes32) {
        return sha256(
            abi.encode(
                DOM_BUY, block.chainid, address(book), e,
                keccak256(abi.encodePacked(p.seats)), keccak256(abi.encodePacked(p.owners)), keccak256(abi.encodePacked(p.refs)), p.keyPart
            )
        );
    }

    function _passes(uint256 signer, bytes32 e, uint256 pk, uint256 n) internal view returns (bytes[] memory p) {
        p = new bytes[](n);
        for (uint256 i = 0; i < n; i++) p[i] = _passSig(signer, e, pk, i, FAR);
    }

    /// The call's pieces for a reservation, signed by `passSigner`.
    function _reservation(bytes32 e, uint256 pk, uint32[] memory seats, uint256 passSigner)
        internal
        view
        returns (SeatBook.Key memory k, bytes[] memory passes)
    {
        k = _key(pk, _reserveDigest(e, seats));
        passes = _passes(passSigner, e, pk, seats.length);
    }

    function _reserve(bytes32 e, uint256 pk, uint32[] memory seats) internal {
        (SeatBook.Key memory k, bytes[] memory passes) = _reservation(e, pk, seats, PASS);
        book.reserve(e, seats, k, passes, FAR);
    }

    /// A purchase of `seats` with its payment signed by `paySigner`;owners and refs derived from the key and seat.
    function _purchase(bytes32 e, uint256 pk, uint32[] memory seats, uint256 paySigner) internal view returns (SeatBook.Purchase memory p) {
        uint256 n = seats.length;
        p.seats = seats;
        p.paid = _paidSig(paySigner, e, pk, seats, FAR);
        p.owners = new address[](n);
        p.refs = new bytes32[](n);
        p.keyPart = keccak256(abi.encode("key part", pk));
        p.paidUntil = FAR;
        for (uint256 i = 0; i < n; i++) {
            p.owners[i] = address(uint160(uint256(keccak256(abi.encode("owner", pk, seats[i])))));
            p.refs[i] = keccak256(abi.encode("ref", pk, seats[i]));
        }
    }

    function _buy(bytes32 e, uint256 pk, SeatBook.Purchase memory p) internal {
        book.buy(e, p, _key(pk, _buyDigest(e, p)));
    }

    function _buyKey(bytes32 e, uint256 pk, SeatBook.Purchase memory p) internal view returns (SeatBook.Key memory) {
        return _key(pk, _buyDigest(e, p));
    }

    function _s(uint32 a) internal pure returns (uint32[] memory s) {
        s = new uint32[](1);
        s[0] = a;
    }

    function _s(uint32 a, uint32 b) internal pure returns (uint32[] memory s) {
        s = new uint32[](2);
        (s[0], s[1]) = (a, b);
    }

    function _run(uint32 from, uint256 n) internal pure returns (uint32[] memory s) {
        s = new uint32[](n);
        for (uint256 i = 0; i < n; i++) s[i] = from + uint32(i);
    }

    function _state(bytes32 e, uint32 seat) internal view returns (uint8) {
        return uint8(book.seatMap(e, seat, 1)[0]);
    }

    function _taken(uint32 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SeatBook.SeatTaken.selector, seat);
    }

    function _sel(bytes4 s) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(s);
    }

    /// The independent fold of one sale onto a head word's fingerprint (kept in the high 26 bytes).
    function _foldOne(uint256 fp, uint256 index, uint32 q, address owner, bytes32 ref, bytes32 keyPart, uint256 blk)
        internal
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(fp, index, uint256(q), owner, ref, keyPart, blk))) & ~uint256((1 << 48) - 1);
    }

    function _foldPurchase(uint256 fp, uint256 index, SeatBook.Purchase memory p, uint256 blk) internal pure returns (uint256, uint256) {
        for (uint256 i = 0; i < p.seats.length; i++) {
            fp = _foldOne(fp, index, p.seats[i], p.owners[i], p.refs[i], p.keyPart, blk);
            index++;
        }
        return (fp, index);
    }

    function _assertHead(bytes32 e, uint256 fp, uint256 count) internal view {
        (uint48 c, bytes26 f) = book.headOf(e);
        assertEq(uint256(c), count, "head count");
        assertEq(bytes32(f), bytes32(fp), "head fingerprint");
    }
}
