/// @title Canonical Privacy Pool
/// @notice Shared withdrawal contract for many privacy protocols.
///         Deposits are handled by per-protocol handler contracts that
///         call commitDeposit() to register new Merkle roots.
contract CanonicalPrivacyPool {
    struct Pool {
        IERC20    token;
        IVerifier verifier;
        address   depositHandler;
        uint256   denomination;
    }

    mapping(uint256 => Pool) public pools;
    uint256 public nextPoolId;

    // Append-only: false → true, never reversed. Safe for public mempool.
    mapping(uint256 => mapping(bytes32 => bool)) public acceptedRoots;     // [poolId][root]
    mapping(uint256 => mapping(bytes32 => bool)) public nullifierHashes;   // [poolId][nullifier]

    // Sponsor fee credits, keyed by token. Claimed out-of-band.
    mapping(address => mapping(IERC20 => uint256)) public sponsorCredits;  // [sponsor][token]

    event PoolRegistered(uint256 indexed poolId, address handler, address verifier);
    event Deposit(uint256 indexed poolId, bytes32 indexed commitment, bytes32 newRoot);
    event Withdrawal(uint256 indexed poolId, bytes32 indexed nullifier, address recipient);
    event FeeCredited(address indexed sponsor, IERC20 indexed token, uint256 amount);

    // ─── Pool registration ────────────────────────────────────────────────

    function registerPool(
        IERC20 token,
        IVerifier verifier,
        address depositHandler,
        uint256 denomination
    ) external returns (uint256 poolId) {
        poolId = nextPoolId++;
        pools[poolId] = Pool(token, verifier, depositHandler, denomination);
        emit PoolRegistered(poolId, depositHandler, address(verifier));
    }

    // ─── Deposit registration (called by per-protocol handler) ────────────

    function commitDeposit(uint256 poolId, bytes32 commitment, bytes32 newRoot) external {
        Pool memory p = pools[poolId];
        require(msg.sender == p.depositHandler, "unauthorized");

        require(p.token.transferFrom(p.depositHandler, address(this), p.denomination));
        acceptedRoots[poolId][newRoot] = true;

        emit Deposit(poolId, commitment, newRoot);
    }

    // ─── Frame 0: VERIFY ──────────────────────────────────────────────────
    // Called with CALLER = ENTRY_POINT, ADDRESS = this, tx.sender = this.
    // Must halt via APPROVE(APPROVE_EXECUTION).

    function verifyWithdrawal(bytes calldata proof) external view {
        require(msg.sender == ENTRY_POINT); // pseudo: 0xaa

        // Validate Frame 2's shape and target.
        require(FRAMEPARAM(mode,   frame=2) == SENDER);        // pseudo
        require(FRAMEPARAM(target, frame=2) == address(this)); // pseudo
        bytes memory cd = FRAMEDATACOPY(frame=2);              // pseudo: full calldata
        require(bytes4(cd[0:4]) == this.withdraw.selector);

        // Decode publicInputs directly from Frame 2's calldata — single source of truth.
        (uint256 poolId, uint256[6] memory pi) = abi.decode(cd[4:], (uint256, uint256[6]));
        // pi = [root, nullifier, recipient, amount, sponsor, fee]

        Pool memory p = pools[poolId];
        require(address(p.verifier) != address(0), "unknown pool");

        // State checks — all SLOADs on tx.sender (= this) storage.
        require(acceptedRoots[poolId][bytes32(pi[0])],    "unknown root");
        require(!nullifierHashes[poolId][bytes32(pi[1])], "spent");
        require(pi[3] == p.denomination,                  "wrong amount");
        require(pi[5] < pi[3],                            "fee too large");

        // Proof verification (stateless).
        require(p.verifier.verify(proof, pi), "invalid proof");

        APPROVE(APPROVE_EXECUTION); // pseudo: halts frame, sets sender_approved = true
    }

    // ─── Frame 2: SENDER ──────────────────────────────────────────────────
    // Called with msg.sender = tx.sender = this. Trusts Frame 0's checks.

    function withdraw(
        uint256 poolId,
        uint256 root, uint256 nullifier, address recipient,
        uint256 amount, address sponsor, uint256 fee
    ) external {
        require(msg.sender == address(this));
        Pool memory p = pools[poolId];

        nullifierHashes[poolId][bytes32(nullifier)] = true;
        require(p.token.transfer(recipient, amount - fee));

        if (fee > 0) {
            sponsorCredits[sponsor][p.token] += fee;
            emit FeeCredited(sponsor, p.token, fee);
        }
        emit Withdrawal(poolId, bytes32(nullifier), recipient);
    }

    // ─── Sponsor claim ────────────────────────────────────────────────────

    function claimFees(IERC20 token, address to) external {
        uint256 amount = sponsorCredits[msg.sender][token];
        sponsorCredits[msg.sender][token] = 0;
        require(token.transfer(to, amount));
    }
}
