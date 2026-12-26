import crypto from "node:crypto";

const MAGIC = Buffer.from("ENV1");

// Format file: MAGIC(4) | salt(16) | iv(12) | authTag(16) | ciphertext  (AES-256-GCM, kunci dari scrypt)
export function decryptEnv(buf, pass) {
  if (!buf.subarray(0, 4).equals(MAGIC)) throw new Error("Format .env.enc tidak dikenal");
  const salt = buf.subarray(4, 20);
  const iv = buf.subarray(20, 32);
  const tag = buf.subarray(32, 48);
  const data = buf.subarray(48);
  try {
    const key = crypto.scryptSync(pass, salt, 32);
    const d = crypto.createDecipheriv("aes-256-gcm", key, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]).toString("utf8");
  } catch {
    throw new Error("ENV_KEY salah atau file .env.enc rusak");
  }
}
