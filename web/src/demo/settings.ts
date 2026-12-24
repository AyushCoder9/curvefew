export const TODAY = `server {
    listen 443 ssl;
    server_name api.example-shop.test;

    ssl_certificate     /etc/ssl/ecdsa-p384.pem;
    ssl_certificate_key /etc/ssl/ecdsa-p384.key;
    ssl_certificate     /etc/ssl/rsa-3072.pem;
    ssl_certificate_key /etc/ssl/rsa-3072.key;

    ssl_protocols  TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
}
`;
export const WORD = "X25519MLKEM768:";
const noRSA = TODAY.replace(/ {4}ssl_certificate\S*\s+\/etc\/ssl\/rsa-3072\.\w+;\n/g, "");

export const PQ_ONLY = TODAY.replace("TLSv1.2 TLSv1.3", "TLSv1.3").replace(":X25519:secp384r1", "");
export const TLS13_ONLY = TODAY.replace("TLSv1.2 TLSv1.3", "TLSv1.3");
export const ONE_WORD = TODAY.replace(WORD, "");
export const P384_ONLY = noRSA;

export const RECIPES: { name: string; text: string }[] = [
  { name: "Post-quantum only", text: PQ_ONLY },
  { name: "TLS 1.3 only", text: TLS13_ONLY },
  { name: "Remove one word", text: ONE_WORD },
  { name: "P-384 certificate only", text: P384_ONLY },
  { name: "Post-quantum certificate only", text: noRSA.replaceAll("ecdsa-p384", "mldsa-65") },
  {
    name: "Two sites, one trap",
    text: `# This site is meant to be post-quantum only.
# nginx accepts the file. Look at the warning.
server {
    listen 443 ssl default_server;
    server_name old.example-shop.test;
    ssl_certificate /etc/ssl/ecdsa-p384.pem;
    ssl_ecdh_curve  X25519;
}
server {
    listen 443 ssl;
    server_name new.example-shop.test;
    ssl_certificate /etc/ssl/ecdsa-p384.pem;
    ssl_protocols   TLSv1.3;
    ssl_ecdh_curve  X25519MLKEM768;
}
`,
  },
];

export const SSH_TODAY = `Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key

KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr,aes128-ctr
PermitRootLogin no
`;
const kex = (list: string) => SSH_TODAY.replace(/KexAlgorithms .*/, `KexAlgorithms ${list}`);
export const SSH_RECIPES: { name: string; text: string }[] = [
  {
    name: "Copy an old hardening guide",
    text: kex("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256"),
  },
  {
    name: "Drop NTRU Prime",
    text: kex("mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256"),
  },
  {
    name: "Drop ML-KEM",
    text: kex(
      "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256",
    ),
  },
  {
    name: "Post-quantum only",
    text: kex("mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"),
  },
  { name: "Ed25519 host key only", text: SSH_TODAY.replace("HostKey /etc/ssh/ssh_host_rsa_key\n", "") },
];
