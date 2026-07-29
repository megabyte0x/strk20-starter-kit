import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";
import type { ReactNode } from "react";
import {
  PUBLIC_VOTE_NOTICE,
  PublicVoteNotice,
  VoteSigningDisclosure,
  VerificationProvenance,
  voteAcceptedMessage,
  voteSignalLabel,
} from "./public-verification";

const { renderToStaticMarkup } = createRequire(import.meta.url)("react-dom/server") as {
  renderToStaticMarkup(node: ReactNode): string;
};

const EXACT_VOTE_NOTICE =
  "Votes are public: your wallet address and signature are published for independent verification.";

test("the shared pre-sign vote notice renders the exact public disclosure", () => {
  assert.equal(PUBLIC_VOTE_NOTICE, EXACT_VOTE_NOTICE);
  assert.match(renderToStaticMarkup(<PublicVoteNotice />), new RegExp(EXACT_VOTE_NOTICE));
});

test("pre-sign disclosure distinguishes network wallet votes from local demo votes", () => {
  const service = renderToStaticMarkup(<VoteSigningDisclosure mode="service" />);
  assert.match(service, new RegExp(EXACT_VOTE_NOTICE));
  assert.doesNotMatch(service, /ephemeral local identity/);

  const demo = renderToStaticMarkup(<VoteSigningDisclosure mode="demo" />);
  assert.match(demo, /ephemeral local identity/);
  assert.match(demo, /not published to the network/);
  assert.doesNotMatch(demo, new RegExp(EXACT_VOTE_NOTICE));
  assert.equal(voteSignalLabel("service"), "SIGNED PUBLIC SIGNAL");
  assert.equal(voteAcceptedMessage("service"), "Signed vote accepted.");
  assert.equal(voteSignalLabel("demo"), "LOCAL DEMO SIGNAL");
  assert.equal(voteAcceptedMessage("demo"), "Local demo vote accepted.");
});

test("real verification provenance renders full CID and configured explorer links", () => {
  const html = renderToStaticMarkup(
    <VerificationProvenance
      post={{
        publicationStatus: "anchored",
        releasedArtifactCid: "bafkrei-full-public-artifact-cid",
        anchor: {
          transactionHash: "0xabc",
          replication: "replicated",
          verification: "anchored",
        },
      }}
      explorerBase="https://sepolia.voyager.online"
      helperAddress="0x444"
      ipfsGateway="https://ipfs.example"
    />,
  );

  assert.match(html, /Verify independently/);
  assert.match(html, /bafkrei-full-public-artifact-cid/);
  assert.match(html, /0xabc/);
  assert.match(html, /https:\/\/sepolia\.voyager\.online\/tx\/0xabc/);
  assert.match(html, /https:\/\/sepolia\.voyager\.online\/contract\/0x444/);
  assert.match(html, /https:\/\/ipfs\.example\/ipfs\/bafkrei-full-public-artifact-cid/);
});

test("demo and non-replicated provenance never claim public gateway or chain verification", () => {
  const demo = renderToStaticMarkup(
    <VerificationProvenance
      post={{
        publicationStatus: "demo",
        releasedArtifactCid: "bafkrei-local-demo",
        anchor: { replication: "local", verification: "local-demo" },
      }}
      explorerBase="https://sepolia.voyager.online"
      helperAddress="0x444"
      ipfsGateway="https://ipfs.example"
    />,
  );
  assert.match(demo, /Local\/non-verifiable/);
  assert.match(demo, /Stored in this browser/);
  assert.match(demo, /no chain verification or public gateway replication is claimed/);
  assert.doesNotMatch(demo, /\/tx\//);
  assert.doesNotMatch(demo, /\/contract\//);
  assert.doesNotMatch(demo, /\/ipfs\//);

  const failed = renderToStaticMarkup(
    <VerificationProvenance
      post={{
        publicationStatus: "anchored",
        releasedArtifactCid: "bafkrei-failed-replication",
        anchor: {
          transactionHash: "0xdef",
          replication: "failed",
          verification: "anchored",
        },
      }}
      explorerBase="https://sepolia.voyager.online"
      helperAddress="0x444"
      ipfsGateway="https://ipfs.example"
    />,
  );
  assert.match(failed, /Replication failed/);
  assert.doesNotMatch(failed, /\/ipfs\//);
});
