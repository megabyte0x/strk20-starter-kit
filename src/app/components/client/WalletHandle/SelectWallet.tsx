"use client";
import styles from "../../../../features/canary/canary.module.css";
import { useStoreWallet } from "../../Wallet/walletContext";
import { useFrontendProvider } from "../provider/providerContext";
import { useEffect, useState } from "react";
import { walletV6, validateAndParseAddress, WalletAccountV6 } from "starknet";
import { myFrontendProviders } from "@/utils/constants";
import { createStore, type Store } from "@starknet-io/get-starknet-discovery";
import type {
  WalletWithStarknetFeatures,
} from '@starknet-io/get-starknet-wallet-standard/features';
import { StandardDisconnect } from "@starknet-io/get-starknet-wallet-standard/features";
import { providerIndexForChain, walletChangeSnapshot } from "@/features/wallet/session";
import { supportsWalletApi } from "@/features/wallet/strk20";


// Normalize wallet identifiers so starknetkit's connector id / SWO name
// ("argentX", "Ready", "Braavos") can be matched against the wallet-standard
// wallet's display name ("Argent X", "Braavos", ...).
function normalizeId(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export default function SelectWallet({ variant = "ctaBig" }: { variant?: "nav" | "ctaBig" }) {
  const selectedWallet = useStoreWallet(state => state.StarknetWalletObject);
  const myWalletAccount = useStoreWallet(state => state.myWalletAccount);
  const walletApiList = useStoreWallet(state => state.walletApiList);
  const chain = useStoreWallet(state => state.chain);
  const { setCurrentFrontendProviderIndex } = useFrontendProvider(state => state);

  const isConnected = useStoreWallet(state => state.isConnected);
  const address = useStoreWallet(state => state.address);

  const setConnectionError = useStoreWallet(state => state.setConnectionError);
  const setWalletSession = useStoreWallet(state => state.setWalletSession);
  const resetWallet = useStoreWallet(state => state.resetWallet);

  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string>("");
  const [pickerOpen, setPickerOpen] = useState(false);
  // Detected Starknet wallets, in render state so the picker updates as wallets register.
  const [wallets, setWallets] = useState<WalletWithStarknetFeatures[]>([]);

  // Create the discovery store once on mount so wallets have time to register
  // before the user opens the picker. eip1193Adapters:[] keeps MetaMask out entirely
  // (no EIP-6963 MetaMask bridging / Snap probing).
  useEffect(() => {
    const store: Store = createStore({ eip1193Adapters: [] });
    setWallets(store.getWallets().slice());
    const unsub = store.subscribe((next) => setWallets(next.slice()));
    return () => unsub();
  }, []);

  // Show every detected wallet except MetaMask (its Snap probing spams an unlock popup)
  // and Braavos (excluded from this starter's picker).
  const pickable = wallets.filter((w) => {
    const id = normalizeId(w.name);
    return !id.includes("metamask") && !id.includes("braavos");
  });

  useEffect(() => {
    if (!selectedWallet || !myWalletAccount) return;
    let active = true;
    let synchronizing = false;

    const unsubscribe = myWalletAccount.onChange((change) => {
      const snapshot = walletChangeSnapshot(change);
      if (snapshot === undefined || synchronizing) return;
      if (snapshot === null) {
        resetWallet();
        return;
      }
      synchronizing = true;
      void (async () => {
        try {
          const providerIndex = providerIndexForChain(snapshot.chain);
          if (providerIndex === undefined) {
            throw new Error("Canary currently supports Starknet Sepolia only. Switch networks and reconnect.");
          }
          const account = await WalletAccountV6.connectSilent(
            myFrontendProviders[providerIndex],
            selectedWallet,
          );
          if (!active) {
            account.unsubscribeChange();
            return;
          }
          if (!account.address) throw new Error("The wallet no longer exposes an authorized account.");
          setCurrentFrontendProviderIndex(providerIndex);
          setWalletSession({
            wallet: selectedWallet,
            account,
            address: validateAndParseAddress(snapshot.address),
            chain: snapshot.chain,
            walletApiList,
          });
        } catch (eventError) {
          if (!active) return;
          resetWallet();
          setConnectionError(eventError instanceof Error ? eventError.message : "Wallet session changed unexpectedly.");
        } finally {
          synchronizing = false;
        }
      })();
    });

    return () => {
      active = false;
      unsubscribe();
      myWalletAccount.unsubscribeChange();
    };
  }, [
    myWalletAccount,
    resetWallet,
    selectedWallet,
    setConnectionError,
    setCurrentFrontendProviderIndex,
    setWalletSession,
    walletApiList,
  ]);

  async function readWalletApiVersions(wallet: WalletWithStarknetFeatures): Promise<string[]> {
    try {
      return (await walletV6.supportedWalletApi(wallet)).map(String);
    } catch {
      try {
        return (await walletV6.supportedSpecs(wallet)).map(String);
      } catch {
        return [];
      }
    }
  }

  // Connect through WalletAccountV6 so standard:connect primes wallet events and
  // every subsequent STRK20 call reaches the selected browser extension.
  async function handleSelectedWallet(selectedWallet: WalletWithStarknetFeatures) {
    const initialAccount = await WalletAccountV6.connect(myFrontendProviders[2], selectedWallet);
    if (!initialAccount.address) throw new Error("No Starknet account was authorized.");
    const chain = String(await walletV6.requestChainId(selectedWallet));
    const providerIndex = providerIndexForChain(chain);
    if (providerIndex === undefined) {
      initialAccount.unsubscribeChange();
      throw new Error("Canary currently supports Starknet Sepolia only. Switch networks and reconnect.");
    }
    const account = initialAccount;
    if (!account.address) throw new Error("No Starknet account was authorized.");
    const versions = await readWalletApiVersions(selectedWallet);
    setCurrentFrontendProviderIndex(providerIndex);
    setWalletSession({
      wallet: selectedWallet,
      account,
      address: validateAndParseAddress(account.address),
      chain,
      walletApiList: versions,
    });
  }

  // Open the wallet picker so the user can choose (Ready, Xverse, ...).
  const openPicker = () => {
    setError("");
    setPickerOpen(true);
  };

  // Connect the wallet the user picked from the modal.
  //
  // We deliberately do NOT use starknetkit's connect() here: it bundles
  // get-starknet-core, whose MetaMask detection (waitForMetaMaskProvider, retries:3)
  // repeatedly dispatches EIP-6963 discovery and probes MetaMask's Starknet Snap,
  // spamming its unlock popup. eip1193Adapters:[] above keeps MetaMask out of discovery
  // entirely, and only the picked wallet ever receives a request().
  async function selectWallet(w: WalletWithStarknetFeatures) {
    setError("");
    setConnecting(true);
    try {
      await handleSelectedWallet(w);
      setConnectionError("");
      setPickerOpen(false);
    } catch (err: any) {
      const message = err?.message ?? "Wallet connection failed.";
      setError(message);
      setConnectionError(message);
    } finally {
      setConnecting(false);
    }
  }

  async function disconnectWallet() {
    setError("");
    let disconnectMessage = "";
    try {
      await selectedWallet?.features[StandardDisconnect].disconnect();
    } catch (disconnectError) {
      disconnectMessage = disconnectError instanceof Error
        ? disconnectError.message
        : "The wallet could not disconnect cleanly.";
    } finally {
      resetWallet();
      if (disconnectMessage) setConnectionError(disconnectMessage);
    }
  }

  const shortAddr = address ? `${address.slice(0, 6)}…${address.slice(-4)}` : "";
  const connectedProviderIndex = providerIndexForChain(chain);
  const networkLabel = connectedProviderIndex === 2
      ? "SEPOLIA"
      : "UNSUPPORTED NETWORK";
  const privacySupported = supportsWalletApi(walletApiList);
  const apiLabel = walletApiList.length ? walletApiList.join(", ") : "UNAVAILABLE";

  const picker = pickerOpen ? (
    <div className={styles.modalOverlay} onClick={() => !connecting && setPickerOpen(false)}>
      <div className={styles.modal} onClick={(e) => e.stopPropagation()}>
        <div className={styles.modalHead}>
          <span className={styles.modalTitle}>Connect a wallet</span>
          <button
            className={styles.modalClose}
            onClick={() => setPickerOpen(false)}
            aria-label="Close"
            disabled={connecting}
          >
            ×
          </button>
        </div>

        {pickable.length ? (
          <div className={styles.walletList}>
            {pickable.map((w) => (
              <button
                key={w.name}
                className={styles.walletRow}
                onClick={() => selectWallet(w)}
                disabled={connecting}
              >
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img className={styles.walletIcon} src={w.icon} alt="" />
                <span className={styles.walletName}>{w.name}</span>
                <span className={styles.walletGo}>{connecting ? "…" : "→"}</span>
              </button>
            ))}
          </div>
        ) : (
          <div className={styles.walletHint}>
            No Starknet wallet detected. Install{" "}
            <a href="https://www.ready.co/" target="_blank" rel="noreferrer">Ready</a> or{" "}
            <a href="https://www.xverse.app/" target="_blank" rel="noreferrer">Xverse</a>.
          </div>
        )}

        {error ? <div className={styles.errorText}>{error}</div> : null}
      </div>
    </div>
  ) : null;

  // Nav variant: a compact Connect pill, or the connected address with disconnect.
  if (variant === "nav") {
    if (isConnected && address) {
      return (
        <button
          className={styles.addrPill}
          onClick={() => void disconnectWallet()}
          title="Disconnect"
        >
          <span className={styles.addrDot} />
          <span className={styles.addrIdentity}>
            <span>{shortAddr}</span>
            <span className={styles.addrMeta}>
              {selectedWallet?.name ?? "Starknet wallet"} · {networkLabel} · {privacySupported ? `API ${apiLabel}` : "NO STRK20 API"}
            </span>
          </span>
          <span className={styles.addrDisconnect}>Disconnect</span>
        </button>
      );
    }
    return (
      <>
        <button className={styles.connectPill} onClick={openPicker}>
          Connect
        </button>
        {picker}
      </>
    );
  }

  // Default (ctaBig): the large solid connect CTA shown in the panel until a
  // wallet is connected.
  return (
    <>
      <button className={styles.btnCta} onClick={openPicker}>
        Connect a Wallet
      </button>
      {picker}
    </>
  );
}
