import { ProviderInterface, RpcProvider } from "starknet";
import { CANARY_SEPOLIA_STRK20_LANE } from "@/contracts/canaryCommitment";

// ─── Example config — swap these for your own token / pool / helper ─────────

// DEMO VALUE: the ERC-20 this starter shields. Replace with the token your app
// moves privately (STRK on Starknet here).
export const addrSTRK = "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d";

// Frontend RPC providers, indexed. Canary operates on Sepolia (2) only;
// other entries remain for starter compatibility and must not be used for STRK20 actions.
// NEXT_PUBLIC_PROVIDER_URL is your Alchemy key (see .env.example).
const alchemyKey = process.env.NEXT_PUBLIC_PROVIDER_URL;
// The .env.example placeholder must not reach a request URL — receipts and
// commitment-event recovery on Sepolia need a node that actually answers.
const hasAlchemyKey = Boolean(alchemyKey) && alchemyKey !== "your_alchemy_key_here";
export const myFrontendProviders: ProviderInterface[] = [
    new RpcProvider({ nodeUrl: "https://starknet-mainnet.g.alchemy.com/starknet/version/rpc/v0_10/" + alchemyKey }),
    new RpcProvider({ nodeUrl: "https://starknet-testnet.public.blastapi.io/rpc/v0_7" }),
    new RpcProvider({
        nodeUrl: hasAlchemyKey
            ? "https://starknet-sepolia.g.alchemy.com/starknet/version/rpc/v0_10/" + alchemyKey
            : "https://starknet-sepolia-rpc.publicnode.com",
    })];

// ─── Example anonymizer (echo helper) ───────────────────────────────────────
// DEMO CONTRACT: StrkInvokeHelper (cairo/src/lib.cairo) just round-trips STRK
// through an open note to exercise the privacy_invoke flow end to end. Replace
// with your real anonymizer that performs an actual protocol action.

// DEMO VALUE: echo helper deployed on Mainnet.
export const Strk20EchoHelperAddress = "0x78ae662e0cc6d1ab2cfeaf2a51ba8783d88e31886f88a794d142f95a6f8735b";

// Echo helper on Sepolia — set NEXT_PUBLIC_STRK20_ECHO_HELPER_SEPOLIA to enable the
// Echo action there. "0x0" = not deployed (the action stays disabled). Deploy a fresh
// instance from the Echo tab, then paste the address into .env.local.
export const Strk20EchoHelperSepolia = process.env.NEXT_PUBLIC_STRK20_ECHO_HELPER_SEPOLIA ?? "0x0";

// Declared class hash of the echo helper (Mainnet + Sepolia). Deploying a fresh
// instance (no constructor args) needs only this class hash + a signed UDC deploy.
// See cairo/address.md.
export const Strk20EchoHelperClassHash = "0x2a4482a13cb7f70dce6f7ba99c4ee6ce404379abeddd9b831b6bf24eb71e137";

// Resolve the echo helper for a frontend provider index (0 = Mainnet, 2 = Sepolia).
// Returns "0x0" when no helper is deployed on that network.
export function echoHelperForIndex(index: number): string {
    if (index === 0) return Strk20EchoHelperAddress;
    if (index === 2) return Strk20EchoHelperSepolia;
    return "0x0";
}

// The app's sole STRK20 network. Used to gate WalletAccountV6 STRK20 actions.
export const Strk20Networks: Record<number, string> = { 2: "SEPOLIA" };

// Canary keeps every network-facing address explicit. A missing value disables
// the corresponding real-wallet action; the UI never falls back to a public
// ERC-20 transfer or labels a demo result as confirmed.
export const canaryTipPoolAddress = process.env.NEXT_PUBLIC_CANARY_TIP_POOL_ADDRESS ?? "";
export const canaryCommitmentHelperAddress =
    process.env.NEXT_PUBLIC_CANARY_COMMITMENT_HELPER_ADDRESS
    ?? CANARY_SEPOLIA_STRK20_LANE.helperAddress;
export const canaryPublicationHelperAddress =
    process.env.NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS ?? "";
export const canaryIpfsGateway = process.env.NEXT_PUBLIC_CANARY_IPFS_GATEWAY ?? "";
export const canaryStrk20PrivacyPoolAddress =
    process.env.NEXT_PUBLIC_CANARY_STRK20_POOL_ADDRESS
    ?? CANARY_SEPOLIA_STRK20_LANE.poolAddress;

export const canaryExplorerBase: Record<number, string> = {
    0: "https://voyager.online",
    2: "https://sepolia.voyager.online",
};
