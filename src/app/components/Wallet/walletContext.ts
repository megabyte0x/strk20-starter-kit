"use client";
import { create } from "zustand";
import { ProviderInterface, AccountInterface, type WalletAccountV6 } from "starknet";
import { type WalletWithStarknetFeatures } from "@starknet-io/get-starknet-wallet-standard/features";


// import { StarknetWindowObject } from "@/app/core/StarknetWindowObject";

export interface WalletState {
    StarknetWalletObject: WalletWithStarknetFeatures | undefined,
    setMyStarknetWalletObject: (wallet: WalletWithStarknetFeatures | undefined) => void,
    address: string,
    setAddressAccount: (address: string) => void,
    chain: string,
    setChain: (chain: string) => void,
    myWalletAccount: WalletAccountV6|undefined;
    setMyWalletAccount: (myWAccount:WalletAccountV6 | undefined)=>void;
    account: AccountInterface | undefined,
    setAccount: (account: AccountInterface) => void,
    provider: ProviderInterface | undefined,
    setProvider: (provider: ProviderInterface) => void,
    isConnected: boolean,
    setConnected: (isConnected: boolean) => void,
    displaySelectWalletUI: boolean,
    setSelectWalletUI: (displaySelectWalletUI: boolean) => void,
    walletApiList: string[],
    setWalletApiList: (version: string[]) => void,
    selectedApiVersion: string,
    setSelectedApiVersion: (version: string) => void,
    connectionError: string,
    setConnectionError: (message: string) => void,
    setWalletSession: (session: {
        wallet: WalletWithStarknetFeatures,
        account: WalletAccountV6,
        address: string,
        chain: string,
        walletApiList: string[],
    }) => void,
    resetWallet: () => void,

}

export const useStoreWallet = create<WalletState>()(set => ({
    StarknetWalletObject: undefined,
    setMyStarknetWalletObject: (wallet: WalletWithStarknetFeatures | undefined) => { set({ StarknetWalletObject: wallet }) },
    address: "",
    setAddressAccount: (address: string) => { set(state => ({ address })) },
    chain: "",
    setChain: (chain: string) => { set(state => ({ chain: chain })) },
    myWalletAccount: undefined,
    setMyWalletAccount: (myWAccount: WalletAccountV6 | undefined) => { set({ myWalletAccount: myWAccount }) },
    account: undefined,
    setAccount: (account: AccountInterface) => { set(state => ({ account })) },
    provider: undefined,
    setProvider: (provider: ProviderInterface) => { set(state => ({ provider: provider })) },
    isConnected: false,
    setConnected: (isConnected: boolean) => { set(state => ({ isConnected })) },
    displaySelectWalletUI: false,
    setSelectWalletUI: (displaySelectWalletUI: boolean) => { set(state => ({ displaySelectWalletUI })) },
    walletApiList: [],
    setWalletApiList: (walletApi: string[]) => { set(state => ({ walletApiList: walletApi })) },
    selectedApiVersion: "default",
    setSelectedApiVersion: (selectedApiVersion: string) => { set(state => ({ selectedApiVersion })) },
    connectionError: "",
    setConnectionError: (connectionError: string) => set({ connectionError }),
    setWalletSession: ({ wallet, account, address, chain, walletApiList }) => set({
        StarknetWalletObject: wallet,
        myWalletAccount: account,
        address,
        chain,
        walletApiList,
        isConnected: true,
        connectionError: "",
    }),
    resetWallet: () => set({
        StarknetWalletObject: undefined,
        address: "",
        chain: "",
        myWalletAccount: undefined,
        account: undefined,
        provider: undefined,
        isConnected: false,
        walletApiList: [],
        selectedApiVersion: "default",
        connectionError: "",
    }),
    }));
