// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/// @title Receipt Pool seat book
/// @notice Allocated seats for an event. A seat is reserved or bought only by a call that the contract itself checks:
/// the seats must be free (or under the caller key's own live reservation), the event's witness must have signed for the
/// buyer's fresh key (a pass for each seat reserved, one payment for the whole list of seats bought), and that key must
/// sign what it asks for. So nothing is recorded without the witness's say, a refused call leaves no trace, and anyone
/// can simulate a call to learn its fate before paying.
/// The witness signs for a key it can see, so it knows which seat a buyer took; it cannot move, take or resell one.
/// Every witness signature carries the time it stops working; until then it works whenever its signer is the witness.
/// No platform admin and no upgrade. An event's sizes are fixed at registration. Its CONTROLLER (the organiser's own
/// account, named at registration) has two powers over its own event and no other: to close sales at once, and to
/// replace the two witnesses after a notice period nobody can shorten. Neither changes a sold seat or ends a live
/// reservation; after a replacement a reserved seat is bought with the NEW pay witness's signature. With no controller
/// named, nobody has these powers, and a leaked witness key has no remedy here.
///
/// An event here has the key the pool's registry gives the same account and salt, so a seat event is the pool event
/// of that key, and only that event's account can register it. The book never calls the registry: it repeats the
/// registry's formula. The key does not name this book, so every signed message names it instead: the witnesses sign
/// EIP-712 typed data in the book's own domain, and the buyer's preimages carry the chain id and the book.
///
/// Each event keeps a head of its sales, packed like a poster's head on the stream: a fingerprint over every sale in
/// order, and their count. A sale's record (owner, ref, key part) is in the Sold log only; with the head, a reader can
/// take the records from any source and still check them. The buyer's key id in that log is NOT under the head: who acts
/// on it (a witness that asks which key bought a seat) reads the log from a node it trusts.
contract SeatBook {
    uint256 private constant SOLD = 1 << 255;
    /// @dev The low 48 bits of a word: a sold seat's block, a reservation's end, or a head's count.
    uint256 private constant LOW48 = (1 << 48) - 1;
    /// @dev The registry's own constant, so an event key here is the registry's key for the same account and salt.
    bytes32 private constant DOM_EVENT_KEY = keccak256("receipt-pool/v1/event-key");
    /// @dev The witnesses' EIP-712 domain: {name "Receipt Pool", version "1", chainId, verifyingContract = this book},
    /// the name and version of the stream's own domain. Built from block.chainid at every call, never cached, so a
    /// signature for one chain works on no other, also after a fork that keeps the book's address.
    bytes32 private constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("Receipt Pool");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 private constant SEAT_PASS_TYPEHASH = keccak256("SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)");
    bytes32 private constant SEAT_PAID_TYPEHASH = keccak256("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)");
    bytes32 private constant DOM_RESERVE = keccak256("receipt-pool/v1/sb-reserve");
    bytes32 private constant DOM_BUY = keccak256("receipt-pool/v1/sb-buy");
    /// @dev RETURN: the low 20 bytes of keccak256("receipt-pool/v1/return"). Nobody holds its key, so a seat sold to it
    /// could never be a ticket.
    address private constant RETURN = address(uint160(uint256(keccak256("receipt-pool/v1/return"))));
    address private constant P256 = address(0x100);

    // The key parts refused at purchase: the X25519 public keys of small order, which give a shared secret of zero
    // whatever the other side's key (the result RFC 7748 section 6.1 says to check for), so no ticket secret could come
    // from them. X25519 reads a key
    // as a little-endian number, clears bit 255 (the top bit of the LAST byte) and reduces it mod p = 2^255 - 19. Five
    // residues are of small order: 0, 1, p - 1 and the two points of order 8. With bit 255 clear a key is a number u
    // below 2^255. If u < p it is its own residue, so it is of small order exactly when it is one of the five (all five
    // are below p). The only u from p up are p, p + 1, ..., p + 18 (= 2^255 - 1), whose residues are 0 to 18; of these
    // only 0 and 1 are among the five (the other three are far above 18). So exactly seven numbers below 2^255 are of
    // small order: the five, p and p + 1, and the contract clears bit 255 and compares the 32 bytes with these seven.
    // Written as the 32 bytes of each key in order. Made by the library (src/seatbook.ts), and checked against it by
    // the tests (a fixture of over a thousand keys carrying the library's verdict).
    bytes32 private constant SMALL_0 = 0x0000000000000000000000000000000000000000000000000000000000000000; // u = 0
    bytes32 private constant SMALL_1 = 0x0100000000000000000000000000000000000000000000000000000000000000; // u = 1
    bytes32 private constant SMALL_2 = 0xecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f; // u = p - 1
    bytes32 private constant SMALL_3 = 0xe0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800; // order 8
    bytes32 private constant SMALL_4 = 0x5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157; // order 8
    bytes32 private constant SMALL_5 = 0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f; // u = p: reads as 0
    bytes32 private constant SMALL_6 = 0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f; // u = p + 1: reads as 1

    /// A replacement's notice is at least a reservation plus this: time for signatures already given to run out.
    uint32 public constant MIN_NOTICE = 15 minutes;

    /// The pool's registry. Only its address is used: an event key is the registry's key for the same account and salt.
    address public immutable registry;

    struct Ev {
        address payWitness; // signs "this key has paid for these seats": the key that can sell
        uint32 seats;
        uint32 reserveWindow;
        uint8 maxGroup;
        bool closed; // until new witnesses take over: no reservations, and purchases only of the buyer's own reserved seats
        address passWitness; // signs reservation passes (the ration): cannot sell
        uint32 replaceNotice;
        address controller;
    }

    struct Proposal {
        address payWitness;
        uint48 from; // 0 = none
        address passWitness;
    }

    /// The buyer's fresh P-256 key (x, y) and its signature (r, s) over what the call asks for.
    struct Key {
        bytes32 x;
        bytes32 y;
        bytes32 r;
        bytes32 s;
    }

    /// One purchase. For each seat (strictly ascending): the owner and the ref. For the whole purchase: `paid`, the pay
    /// witness's signature over exactly this list of seats; `keyPart`, the buyer's X25519 public key; `paidUntil`, the
    /// last second the pay signature works.
    struct Purchase {
        uint32[] seats;
        bytes paid;
        address[] owners;
        bytes32[] refs;
        bytes32 keyPart;
        uint48 paidUntil;
    }

    mapping(bytes32 => Ev) public events;
    mapping(bytes32 => Proposal) public proposals;
    /// @dev eventKey => seat => one of: 0 (free); holder (160 bits) << 48 | until (48 bits), a reservation, live while
    /// until > now; SOLD | index (48 bits) << 48 | block (48 bits), a sale. The holder is the low 160 bits of the key id.
    mapping(bytes32 => mapping(uint256 => uint256)) private _seat;
    /// @dev keccak256(eventKey, keyId) => 1 after a reservation, 2 after a purchase.
    mapping(bytes32 => uint256) private _key;
    /// @dev eventKey => the head of its sales: fingerprint (26 bytes) || count (uint48).
    mapping(bytes32 => uint256) private _sales;

    event Registered(
        bytes32 indexed eventKey, address payWitness, address passWitness, address controller, uint32 seats, uint32 reserveWindow, uint32 replaceNotice, uint8 maxGroup
    );
    event SalesClosed(bytes32 indexed eventKey);
    event WitnessesProposed(bytes32 indexed eventKey, address payWitness, address passWitness, uint48 from);
    event ProposalWithdrawn(bytes32 indexed eventKey);
    event WitnessesReplaced(bytes32 indexed eventKey, address payWitness, address passWitness);
    event Reserved(bytes32 indexed eventKey, bytes32 keyId, uint32[] seats, uint64 until);
    /// The sales of one purchase: seat k of the list is sale firstIndex + k of the event.
    event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart);

    error BadEvent();
    error BadGroup();
    error KeyUsed();
    error BadKeyPart();
    error BadToken();
    error BadSignature();
    error Expired();
    error Closed();
    error NotController();
    error NoProposal();
    error TooEarly();
    error SeatTaken(uint32 seat);
    error BadSeat(uint32 seat);

    constructor(address registry_) {
        registry = registry_;
    }

    /// @notice Registers the seat event of the pool event that the registry names for the sender and `salt`.
    /// @param controller the account that may close this event's sales and replace its witnesses; zero = nobody, ever.
    /// Never a witness: one leaked key would then both sell and choose who sells.
    /// @param reserveWindow seconds a reservation lasts: not zero, or no reservation would ever be live.
    /// @param replaceNotice seconds between proposing new witnesses and their taking over: at least reserveWindow + MIN_NOTICE.
    function register(
        bytes32 salt,
        address payWitness,
        address passWitness,
        address controller,
        uint32 seats,
        uint32 reserveWindow,
        uint32 replaceNotice,
        uint8 maxGroup
    ) external returns (bytes32 eventKey) {
        eventKey = keccak256(abi.encode(DOM_EVENT_KEY, block.chainid, registry, msg.sender, salt));
        Ev storage e = events[eventKey];
        if (e.payWitness != address(0)) revert BadEvent();
        if (!_witnessesOk(payWitness, passWitness, controller)) revert BadEvent();
        if (seats == 0 || maxGroup == 0 || reserveWindow == 0) revert BadEvent();
        if (replaceNotice < uint256(reserveWindow) + MIN_NOTICE) revert BadEvent();
        (e.payWitness, e.seats, e.reserveWindow, e.maxGroup) = (payWitness, seats, reserveWindow, maxGroup);
        (e.passWitness, e.replaceNotice, e.controller) = (passWitness, replaceNotice, controller);
        emit Registered(eventKey, payWitness, passWitness, controller, seats, reserveWindow, replaceNotice, maxGroup);
    }

    /// @dev Three different keys, the two witnesses never zero (a zero controller is "nobody").
    function _witnessesOk(address payWitness, address passWitness, address controller) private pure returns (bool) {
        return payWitness != address(0) && passWitness != address(0) && payWitness != passWitness && payWitness != controller && passWitness != controller;
    }

    function _controlled(bytes32 eventKey) private view returns (Ev storage e) {
        e = events[eventKey];
        address controller = e.controller; // zero for an event with no controller, and for one never registered
        if (controller == address(0) || msg.sender != controller) revert NotController();
    }

    /// @notice Stops new reservations at once: for a leaked witness key, or to end a sale. A buyer who had already
    /// reserved can still buy those seats while the reservation is live (before the second `until`). A seat under no
    /// live reservation cannot be bought while sales are closed, also by a buyer who has paid for it. The close alone is
    /// no reason to give that payment back: its signature buys again if sales open again under the same pay witness
    /// (the refund rule is SPEC 5.4's). Sold seats stay sold.
    /// Any pending proposal is withdrawn, or anyone could open the sales again once its notice has passed. So sales
    /// open again only through a proposal made AFTER the close: to replace a leaked witness, close first, then propose.
    /// (A thief holding the pay key gains nothing from the reserved buyers' grace: before the close they could buy a
    /// free seat outright, and after it they can buy only what they had reserved, which they could have bought then.)
    function closeSales(bytes32 eventKey) external {
        _controlled(eventKey).closed = true;
        emit SalesClosed(eventKey);
        if (proposals[eventKey].from != 0) {
            delete proposals[eventKey];
            emit ProposalWithdrawn(eventKey);
        }
    }

    /// @notice Names the witnesses that will replace the event's own after its notice period. Until then the present
    /// ones go on signing (unless sales are closed), so a buyer holding a signature has the whole notice to use it: up
    /// to and including the second `from`. A buyer who reserves late in the notice may still hold the seats after it,
    /// and then needs the new pay witness's signature.
    /// Proposing again starts the notice again. A proposal does not lapse: one no longer wanted is withdrawn.
    function proposeWitnesses(bytes32 eventKey, address payWitness, address passWitness) external {
        Ev storage e = _controlled(eventKey);
        if (!_witnessesOk(payWitness, passWitness, e.controller)) revert BadEvent();
        uint48 from = uint48(block.timestamp) + e.replaceNotice;
        proposals[eventKey] = Proposal(payWitness, from, passWitness);
        emit WitnessesProposed(eventKey, payWitness, passWitness, from);
    }

    function withdrawProposal(bytes32 eventKey) external {
        _controlled(eventKey);
        if (proposals[eventKey].from == 0) revert NoProposal();
        delete proposals[eventKey];
        emit ProposalWithdrawn(eventKey);
    }

    /// @notice Puts a proposal into force after its `from`; anyone may send it. Signatures of a witness that
    /// is replaced stop working here, unless its key is named again while they still run. Closed sales open again. Not
    /// in the second `from` itself, which an old signature may still name as its last: the two never meet in one block.
    function replaceWitnesses(bytes32 eventKey) external {
        Proposal memory p = proposals[eventKey];
        if (p.from == 0) revert NoProposal();
        if (block.timestamp <= p.from) revert TooEarly();
        Ev storage e = events[eventKey];
        (e.payWitness, e.passWitness, e.closed) = (p.payWitness, p.passWitness, false);
        delete proposals[eventKey];
        emit WitnessesReplaced(eventKey, p.payWitness, p.passWitness);
    }

    /// @notice Reserves up to maxGroup seats together, or none of them. One pass a seat, so the ration counts seats.
    /// A pass names the key and a place in the group, not a seat: it fits any seats that key asks for. But a key that
    /// signs a second reservation leaves two live: anyone may send either while passes for that key run, and the first
    /// to land is the one the key gets. A client that must not get the first seats back asks with a new key.
    /// The passes stop working after `passesUntil` (the witness chose it and signed it): an unused pass cannot be saved
    /// up, and a reservation that failed cannot be sent again by a stranger long after, unless that key gets new passes.
    /// @dev The seats are checked first, so a reservation that lost a race reverts before any signature check.
    function reserve(bytes32 eventKey, uint32[] calldata seats, Key calldata k, bytes[] calldata passes, uint48 passesUntil) external {
        Ev storage e = events[eventKey];
        if (e.payWitness == address(0)) revert BadEvent();
        if (e.closed) revert Closed();
        if (seats.length == 0 || seats.length > e.maxGroup || passes.length != seats.length) revert BadGroup();
        if (block.timestamp > passesUntil) revert Expired();
        bytes32 keyId = _keyId(k);
        bytes32 slot = keccak256(abi.encode(eventKey, keyId));
        if (_key[slot] != 0) revert KeyUsed();
        uint64 until = uint48(block.timestamp) + e.reserveWindow; // added as uint48, the width it is kept in
        _take(eventKey, seats, e.seats, (_holder(keyId) << 48) | until, keyId, false);
        _checkPasses(e.passWitness, eventKey, keyId, passes, passesUntil);
        if (!_p256(_reserveDigest(eventKey, seats), k)) revert BadSignature();
        _key[slot] = 1;
        emit Reserved(eventKey, keyId, seats, until);
    }

    /// @notice Buys seats that are free or under this key's own live reservation: all of them, or none. The pay
    /// witness's one signature names this key, the exact list of seats and `paidUntil`, after which it buys nothing. It
    /// buys that list and no other: not a part of it, and not with seats of another signature. A key buys once, so
    /// however many lists a witness signs for one key id, at most one of them is ever bought.
    /// Until `paidUntil` the signed call buys its seats whenever they are free (while sales are open and its signer is
    /// the pay witness), whoever sends it: the book cannot tell
    /// one payment from another, and the key id is the only payment id it has. So the pay witness keeps a payment tied
    /// to its key id: it signs another list for it only under the same key id, and refunds it only when nothing it
    /// signed for that key id can buy any more (SPEC 5.4).
    /// Refused as well: an owner that is zero or RETURN, a ref that is zero, and a key part of small order (no ticket
    /// could come from any of them, and the seat could never be sold again).
    function buy(bytes32 eventKey, Purchase calldata p, Key calldata k) external {
        Ev storage e = events[eventKey];
        uint256 n = p.seats.length;
        if (e.payWitness == address(0)) revert BadEvent();
        if (n == 0 || n > e.maxGroup || p.owners.length != n || p.refs.length != n) revert BadGroup();
        if (block.timestamp > p.paidUntil) revert Expired();
        if (_smallOrder(p.keyPart)) revert BadKeyPart();
        bytes32 keyId = _keyId(k);
        bytes32 slot = keccak256(abi.encode(eventKey, keyId));
        if (_key[slot] == 2) revert KeyUsed();
        uint256 head = _sales[eventKey];
        uint256 first = head & LOW48;
        _take(eventKey, p.seats, e.seats, SOLD | (first << 48) | uint48(block.number), keyId, e.closed);
        _sales[eventKey] = _sell(p, head);
        if (!_signed(e.payWitness, _paidDigest(eventKey, keyId, p), p.paid)) revert BadToken();
        if (!_p256(_buyDigest(eventKey, p), k)) revert BadSignature();
        _key[slot] = 2;
        _emitSold(eventKey, keyId, first, p);
    }

    /// @dev Its own function only to keep `buy` within the stack the pinned build (no via-IR) allows.
    function _emitSold(bytes32 eventKey, bytes32 keyId, uint256 first, Purchase calldata p) private {
        emit Sold(eventKey, keyId, uint48(first), p.seats, p.owners, p.refs, p.keyPart);
    }

    /// @dev Writes `mark` on every seat, each of which must be in range, above the seat before it, and free or under
    /// `keyId`'s live reservation (a purchase only). A sale's mark carries its index, one more for each seat.
    /// `reservedOnly` (a purchase while sales are closed): a free seat is refused too.
    function _take(bytes32 eventKey, uint32[] calldata seats, uint32 total, uint256 mark, bytes32 keyId, bool reservedOnly) private {
        mapping(uint256 => uint256) storage seat = _seat[eventKey];
        bool buying = mark & SOLD != 0;
        uint256 holder = _holder(keyId);
        uint256 prev;
        for (uint256 i = 0; i < seats.length; i++) {
            uint32 q = seats[i];
            if (q >= total || (i != 0 && q <= prev)) revert BadSeat(q);
            prev = q;
            uint256 st = seat[q];
            if (st & SOLD != 0) revert SeatTaken(q);
            if (uint48(st) > block.timestamp) {
                if (!buying || (st >> 48) != holder) revert SeatTaken(q);
            } else if (reservedOnly) {
                revert Closed();
            }
            seat[q] = buying ? mark + (i << 48) : mark;
        }
    }

    /// @dev Pass i: SeatPass(eventKey, keyId, place = i, passesUntil) by passWitness.
    function _checkPasses(address passWitness, bytes32 eventKey, bytes32 keyId, bytes[] calldata passes, uint48 passesUntil) private view {
        bytes32 domain = _domain();
        for (uint256 i = 0; i < passes.length; i++) {
            bytes32 digest = _typed(domain, keccak256(abi.encode(SEAT_PASS_TYPEHASH, eventKey, keyId, i, passesUntil)));
            if (!_signed(passWitness, digest, passes[i])) revert BadToken();
        }
    }

    /// @dev The witnesses' domain separator, from block.chainid now (see DOMAIN_TYPEHASH).
    function _domain() private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @dev What the pay witness signs for a purchase: SeatPaid(eventKey, keyId, seats, paidUntil). EIP-712 encodes an
    /// array as the keccak256 of its items, each a 32-byte word, which is what abi.encodePacked makes of it.
    function _paidDigest(bytes32 eventKey, bytes32 keyId, Purchase calldata p) private view returns (bytes32) {
        bytes32 seats = keccak256(abi.encodePacked(p.seats));
        return _typed(_domain(), keccak256(abi.encode(SEAT_PAID_TYPEHASH, eventKey, keyId, seats, p.paidUntil)));
    }

    /// @dev The EIP-712 digest of a struct hash: keccak256(0x1901 || domain separator || struct hash).
    function _typed(bytes32 domain, bytes32 structHash) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    /// @dev Checks each seat's owner and ref (BadGroup), and folds the purchase's sales onto the head `head` in the
    /// order of the seats: fingerprint' = the first 26 bytes of
    /// keccak256(abi.encode(fingerprint as a word, index, seat, owner, ref, keyPart, block)), index = the count before;
    /// count' = count + 1. Returns the new head.
    /// A count cannot reach 2^48 (each sale writes a storage word), so it never carries into the fingerprint, and an
    /// index always fits its 48 bits in the seat's word.
    function _sell(Purchase calldata p, uint256 head) private view returns (uint256) {
        uint256 index = head & LOW48;
        uint256 fingerprint = head & ~LOW48;
        for (uint256 i = 0; i < p.seats.length; i++) {
            (address owner, bytes32 ref) = (p.owners[i], p.refs[i]);
            if (owner == address(0) || owner == RETURN || ref == bytes32(0)) revert BadGroup();
            fingerprint = uint256(keccak256(abi.encode(fingerprint, index, p.seats[i], owner, ref, p.keyPart, uint48(block.number)))) & ~LOW48;
            index++;
        }
        return fingerprint | index;
    }

    function _reserveDigest(bytes32 eventKey, uint32[] calldata seats) private view returns (bytes32) {
        return sha256(abi.encode(DOM_RESERVE, block.chainid, address(this), eventKey, keccak256(abi.encodePacked(seats))));
    }

    function _buyDigest(bytes32 eventKey, Purchase calldata p) private view returns (bytes32) {
        return sha256(
            abi.encode(
                DOM_BUY, block.chainid, address(this), eventKey,
                keccak256(abi.encodePacked(p.seats)), keccak256(abi.encodePacked(p.owners)), keccak256(abi.encodePacked(p.refs)), p.keyPart
            )
        );
    }

    /// @dev Clears bit 255 (the top bit of the last byte) and compares with the seven numbers below 2^255 of small order.
    function _smallOrder(bytes32 keyPart) private pure returns (bool) {
        bytes32 u = keyPart & ~bytes32(uint256(0x80));
        return u == SMALL_0 || u == SMALL_1 || u == SMALL_2 || u == SMALL_3 || u == SMALL_4 || u == SMALL_5 || u == SMALL_6;
    }

    function _keyId(Key calldata k) private pure returns (bytes32) {
        return keccak256(abi.encode(k.x, k.y));
    }

    function _holder(bytes32 keyId) private pure returns (uint256) {
        return uint256(uint160(uint256(keyId)));
    }

    /// @notice The seat map in one call: for each seat, 0 = free, 1 = reserved now, 2 = sold. A number at or above the
    /// event's `seats` is no seat and reads 0: the caller asks within them.
    function seatMap(bytes32 eventKey, uint32 from, uint32 count) external view returns (bytes memory map) {
        map = new bytes(count);
        mapping(uint256 => uint256) storage seat = _seat[eventKey];
        for (uint256 i = 0; i < count; i++) {
            uint256 st = seat[from + i];
            map[i] = st & SOLD != 0 ? bytes1(0x02) : (uint48(st) > block.timestamp ? bytes1(0x01) : bytes1(0x00));
        }
    }

    /// @notice What a key has done in an event: 0 = nothing, 1 = reserved (whether or not that reservation is still
    /// live), 2 = bought. A key that reads 2 never buys there again. What a pay witness asks, at a finalised block,
    /// before it gives a payment back (SPEC 5.4).
    function keyState(bytes32 eventKey, bytes32 keyId) external view returns (uint8) {
        return uint8(_key[keccak256(abi.encode(eventKey, keyId))]);
    }

    /// @notice For each seat, the block its sale was recorded in (as 48 bits) and the sale's index among the event's
    /// sales (both 0 when not sold; no sale is in block 0). The sale's own record (owner, ref, key part) is in the Sold log of that
    /// block, so a reader fetches it directly and never scans a range; the indexes order the sales without trusting
    /// log order, and the fold of the records in index order must reach the event's head (headOf).
    function soldBlocks(bytes32 eventKey, uint32 from, uint32 count) external view returns (uint48[] memory blocks, uint48[] memory indexes) {
        blocks = new uint48[](count);
        indexes = new uint48[](count);
        mapping(uint256 => uint256) storage seat = _seat[eventKey];
        for (uint256 i = 0; i < count; i++) {
            uint256 st = seat[from + i];
            if (st & SOLD != 0) (blocks[i], indexes[i]) = (uint48(st), uint48(st >> 48));
        }
    }

    /// @notice How many seats of the event are sold, and the fingerprint of the sales: zero for none, then for each sale
    /// in order the first 26 bytes of the keccak256 of seven words: the fingerprint before as a word (26 bytes, then 6
    /// zero bytes), the sale's index, seat, owner, ref, key part and block (uint48).
    function headOf(bytes32 eventKey) external view returns (uint48 count, bytes26 fingerprint) {
        uint256 head = _sales[eventKey];
        return (uint48(head), bytes26(bytes32(head)));
    }

    /// @notice `headOf` for several events at one block: each word is fingerprint (26 bytes) || count (uint48).
    function headsOf(bytes32[] calldata eventKeys) external view returns (bytes32[] memory out) {
        out = new bytes32[](eventKeys.length);
        for (uint256 i = 0; i < eventKeys.length; i++) {
            out[i] = bytes32(_sales[eventKeys[i]]);
        }
    }

    function _p256(bytes32 digest, Key calldata k) private view returns (bool) {
        (bool ok, bytes memory out) = P256.staticcall(abi.encode(digest, k.r, k.s, k.x, k.y));
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    /// @dev A 65-byte secp256k1 signature (r, s, v) by `witness` over `digest`. `witness` is never zero (register).
    function _signed(address witness, bytes32 digest, bytes calldata sig) private pure returns (bool) {
        if (sig.length != 65) return false;
        bytes32 r;
        bytes32 s_;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(sig.offset)
            s_ := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        return ecrecover(digest, v, r, s_) == witness;
    }
}
