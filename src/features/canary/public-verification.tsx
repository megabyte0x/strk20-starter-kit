import type { PublicPost } from "./types";

type VerifiablePost =
  | Pick<
      Extract<PublicPost, { publicationStatus: "anchored" }>,
      "publicationStatus" | "releasedArtifactCid" | "anchor"
    >
  | Pick<
      Extract<PublicPost, { publicationStatus: "demo" }>,
      "publicationStatus" | "releasedArtifactCid" | "anchor"
    >;

export const PUBLIC_VOTE_NOTICE =
  "Votes are public: your wallet address and signature are published for independent verification.";

export function voteSignalLabel(mode: "service" | "demo") {
  return mode === "service" ? "SIGNED PUBLIC SIGNAL" : "LOCAL DEMO SIGNAL";
}

export function voteAcceptedMessage(mode: "service" | "demo") {
  return mode === "service" ? "Signed vote accepted." : "Local demo vote accepted.";
}

export function PublicVoteNotice({ className }: { className?: string }) {
  return <small className={className}>{PUBLIC_VOTE_NOTICE}</small>;
}

export function VoteSigningDisclosure({
  mode,
  className,
}: {
  mode: "service" | "demo";
  className?: string;
}) {
  if (mode === "service") return <PublicVoteNotice className={className} />;

  return (
    <small className={className}>
      Local demo only: this vote uses an ephemeral local identity and is not published to the network.
    </small>
  );
}

export function VerificationProvenance(props: {
  post: VerifiablePost;
  explorerBase: string;
  helperAddress?: string;
  ipfsGateway?: string;
  className?: string;
}) {
  const { post } = props;
  const replicated = post.anchor.replication === "replicated";
  const replicationLabel = replicated
    ? "Replicated"
    : post.anchor.replication === "failed"
      ? "Replication failed; retained locally"
      : "Stored locally; public gateway retrieval is not claimed";
  const explorerBase = props.explorerBase.replace(/\/+$/, "");
  const ipfsGateway = props.ipfsGateway?.replace(/\/+$/, "");

  if (post.publicationStatus === "demo") {
    return (
      <aside aria-label="Artifact provenance" className={props.className}>
        <strong>Local/non-verifiable</strong>
        <p>Stored in this browser; no chain verification or public gateway replication is claimed.</p>
        <code>{post.releasedArtifactCid}</code>
      </aside>
    );
  }

  return (
    <aside aria-label="Independent verification" className={props.className}>
      <strong>Verify independently</strong>
      <dl>
        <div>
          <dt>Released artifact CID</dt>
          <dd><code>{post.releasedArtifactCid}</code></dd>
        </div>
        <div>
          <dt>Anchor transaction</dt>
          <dd>
            <a
              href={`${explorerBase}/tx/${post.anchor.transactionHash}`}
              target="_blank"
              rel="noreferrer"
            >
              <code>{post.anchor.transactionHash}</code>
            </a>
          </dd>
        </div>
      </dl>
      <p>{replicationLabel}</p>
      {replicated && ipfsGateway ? (
        <a
          href={`${ipfsGateway}/ipfs/${encodeURIComponent(post.releasedArtifactCid)}`}
          target="_blank"
          rel="noreferrer"
        >
          Open replicated artifact ↗
        </a>
      ) : null}
      {props.helperAddress ? (
        <a
          href={`${explorerBase}/contract/${props.helperAddress}`}
          target="_blank"
          rel="noreferrer"
        >
          Open publication helper ↗
        </a>
      ) : null}
    </aside>
  );
}
