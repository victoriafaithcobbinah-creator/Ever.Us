import { GoogleGenAI } from '@google/genai';
import crypto from 'crypto';
import { and, asc, desc, eq, gt, inArray, isNull, lte, ne, sql } from 'drizzle-orm';
import express, { NextFunction, Request, Response } from 'express';
import fs from 'fs';
import http from 'http';
import multer from 'multer';
import path from 'path';
import QRCode from 'qrcode';
import { createServer as createViteServer } from 'vite';
import { WebSocket, WebSocketServer } from 'ws';
import { db, ensurePostgresRlsPolicies, getPoolMetrics, pool, runWithRlsContext, withRlsBypass } from './src/db/index.ts';
import {
  aiMessages,
  bucketListItems,
  coupleMembers,
  coupleNotes,
  couples,
  devices,
  emailVerifications,
  encryptedMessages,
  gameSessions,
  goals,
  habits,
  invitations,
  locationPreferences,
  locationUpdates,
  loveInteractions,
  memories,
  memoryAlbums,
  memoryComments,
  messageAttachments,
  notificationPreferences,
  notifications,
  plans,
  planUpdates,
  savedPlaces,
  savedVerses,
  sessions,
  specialDates,
  spinActivities,
  spinHistory,
  taskCompletions,
  tasks,
  users,
  wallpaperApprovals,
  wallpapers,
} from './src/db/schema.ts';
import { adminAuth } from './src/lib/firebase-admin.ts';

// --- Daily Bible Verses ---
export interface DailyVerse {
  reference: string;
  text: string;
  translation: string;
}

export const BIBLE_VERSES: DailyVerse[] = [
  {
    reference: '1 Corinthians 13:4–7',
    text: 'Love is patient and is kind. Love doesn’t envy. Love doesn’t brag, is not proud, doesn’t behave itself inappropriately, doesn’t seek its own way, is not provoked, takes no account of evil; bears all things, believes all things, hopes all things, and endures all things.',
    translation: 'WEB',
  },
  {
    reference: 'Song of Solomon 8:7',
    text: 'Many waters can’t quench love, neither can floods drown it. If a man would give all the wealth of his house for love, he would be utterly scorned.',
    translation: 'WEB',
  },
  {
    reference: 'Ecclesiastes 4:9–10',
    text: 'Two are better than one, because they have a good reward for their labor. For if they fall, the one will lift up his fellow.',
    translation: 'WEB',
  },
  {
    reference: 'Colossians 3:14',
    text: 'Above all these things, walk in love, which is the bond of perfection.',
    translation: 'WEB',
  },
  {
    reference: '1 John 4:18',
    text: 'There is no fear in love; but perfect love casts out fear, because fear has punishment. He who fears is not made perfect in love.',
    translation: 'WEB',
  },
  {
    reference: 'Proverbs 3:3–4',
    text: 'Don’t let kindness and truth forsake you. Bind them around your neck. Write them on the tablet of your heart. So you will find favor, and good understanding in the sight of God and man.',
    translation: 'WEB',
  },
  {
    reference: 'Ruth 1:16',
    text: 'Don’t urge me to leave you, and to return from following you, for where you go, I will go; and where you stay, I will stay. Your people will be my people, and your God my God.',
    translation: 'WEB',
  },
  {
    reference: 'Ephesians 4:2',
    text: 'With all lowliness and humility, with patience, bearing with one another in love.',
    translation: 'WEB',
  },
  {
    reference: 'Song of Solomon 3:4',
    text: 'I found him whom my soul loves. I held him, and would not let him go.',
    translation: 'WEB',
  },
  {
    reference: '1 Peter 4:8',
    text: 'And above all things be earnest in your love among yourselves, for love covers a multitude of sins.',
    translation: 'WEB',
  },
  {
    reference: 'Philippians 1:3',
    text: 'I thank my God whenever I remember you.',
    translation: 'WEB',
  },
  {
    reference: 'John 15:12',
    text: 'This is my commandment, that you love one another, even as I have loved you.',
    translation: 'WEB',
  },
  {
    reference: 'Romans 12:10',
    text: 'In love of the brothers be tenderly affectionate to one another; in honor preferring one another.',
    translation: 'WEB',
  },
  {
    reference: 'Proverbs 17:17',
    text: 'A friend loves at all times; and a brother is born for adversity.',
    translation: 'WEB',
  },
  {
    reference: 'Psalm 138:8',
    text: 'Yahweh will fulfill that which concerns me. Your loving kindness, Yahweh, endures forever.',
    translation: 'WEB',
  },
  {
    reference: '1 Corinthians 16:14',
    text: 'Let all that you do be done in love.',
    translation: 'WEB',
  },
  {
    reference: 'Psalm 143:8',
    text: 'Cause me to hear your loving kindness in the morning, for I trust in you. Cause me to know the way in which I should walk, for I lift up my soul to you.',
    translation: 'WEB',
  },
  {
    reference: 'Jeremiah 29:11',
    text: 'For I know the thoughts that I think toward you, says Yahweh, thoughts of peace, and not of evil, to give you hope and a future.',
    translation: 'WEB',
  },
  {
    reference: 'Ephesians 4:32',
    text: 'Be kind to one another, tenderhearted, forgiving each other, just as God also in Christ forgave you.',
    translation: 'WEB',
  },
  {
    reference: 'Song of Solomon 2:16',
    text: 'My beloved is mine, and I am his.',
    translation: 'WEB',
  },
  {
    reference: '1 John 4:19',
    text: 'We love him, because he first loved us.',
    translation: 'WEB',
  },
  {
    reference: 'Lamentations 3:22–23',
    text: 'It is because of Yahweh’s loving kindnesses that we are not consumed, because his compassion doesn’t fail. They are new every morning. Great is your faithfulness.',
    translation: 'WEB',
  },
  {
    reference: 'Proverbs 31:29',
    text: 'Many women do noble things, but you excel them all.',
    translation: 'WEB',
  },
  {
    reference: '1 Thessalonians 3:12',
    text: 'May the Lord make you to increase and abound in love toward one another, and toward all men, even as we also do toward you.',
    translation: 'WEB',
  },
  {
    reference: 'Psalm 37:4',
    text: 'Also delight yourself in Yahweh, and he will give you the desires of your heart.',
    translation: 'WEB',
  },
  {
    reference: 'Proverbs 16:9',
    text: 'A man’s heart plans his course, but Yahweh directs his steps.',
    translation: 'WEB',
  },
  {
    reference: 'Romans 15:5–6',
    text: 'Now the God of patience and of encouragement grant you to be of the same mind with one another according to Christ Jesus, that with one accord you may with one mouth glorify the God and Father of our Lord Jesus Christ.',
    translation: 'WEB',
  },
  {
    reference: 'Matthew 19:6',
    text: 'So that they are no more two, but one flesh. What therefore God has joined together, don’t let man tear apart.',
    translation: 'WEB',
  },
  {
    reference: 'Zephaniah 3:17',
    text: 'Yahweh, your God, is among you, a mighty one who will save. He will rejoice over you with joy. He will calm you in his love. He will rejoice over you with singing.',
    translation: 'WEB',
  },
  {
    reference: 'Psalm 90:14',
    text: 'Satisfy us in the morning with your loving kindness, that we may rejoice and be glad all our days.',
    translation: 'WEB',
  },
  {
    reference: '2 Thessalonians 3:5',
    text: 'May the Lord direct your hearts into God’s love, and into the perseverance of Christ.',
    translation: 'WEB',
  },
];

export function getVerseForDate(date = new Date()): DailyVerse & { dayKey: string } {
  const start = new Date(date.getFullYear(), 0, 0);
  const diff = date.getTime() - start.getTime();
  const oneDay = 1000 * 60 * 60 * 24;
  const dayOfYear = Math.floor(diff / oneDay);
  const index = (dayOfYear + date.getFullYear()) % BIBLE_VERSES.length;
  const dayKey = date.toISOString().slice(0, 10);
  return {
    ...BIBLE_VERSES[index],
    dayKey,
  };
}

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update(process.env.SQL_PASSWORD || 'everus-session-key-v2').digest('hex');
const UPLOADS_ROOT = path.resolve(process.cwd(), 'uploads');
if (!fs.existsSync(UPLOADS_ROOT)) {
  fs.mkdirSync(UPLOADS_ROOT, { recursive: true });
}

// --- Password, PIN, Token & Couple-At-Rest Chat Cryptography ---
function hashSecret(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifySecret(plain: string, stored: string): boolean {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expectedHex] = stored.split(':');
  const derived = crypto.scryptSync(plain, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function hashToken(rawToken: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(rawToken).digest('hex');
}

function deriveCoupleChatKey(coupleSecret: string, coupleId: string): Buffer {
  const ikm = Buffer.from(`${coupleSecret || 'default'}:${SESSION_SECRET}`, 'utf8');
  const salt = Buffer.from(coupleId, 'utf8');
  const info = Buffer.from('EverUs-Couple-Chat-AES-256-GCM-v2', 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));
}

function encryptCouplePayload(coupleSecret: string, coupleId: string, payload: { text?: string; sticker?: string }): { ciphertext: string; iv: string } {
  const key = deriveCoupleChatKey(coupleSecret, coupleId);
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([encrypted, tag]);
  return {
    ciphertext: combined.toString('base64'),
    iv: `srv:${nonce.toString('base64')}`,
  };
}

function decryptCouplePayload(coupleSecret: string, coupleId: string, ciphertext: string, iv: string): { text?: string; sticker?: string } | null {
  if (!iv || !iv.startsWith('srv:')) return null;
  try {
    const key = deriveCoupleChatKey(coupleSecret, coupleId);
    const nonce = Buffer.from(iv.slice(4), 'base64');
    const combined = Buffer.from(ciphertext, 'base64');
    if (combined.length < 16) return null;
    const tag = combined.subarray(combined.length - 16);
    const encrypted = combined.subarray(0, combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
    return JSON.parse(plain) as { text?: string; sticker?: string };
  } catch {
    return null;
  }
}

async function ensureCoupleSecret(coupleId: string): Promise<string> {
  const [c] = await db.select({ couple_secret: couples.couple_secret }).from(couples).where(eq(couples.id, coupleId)).limit(1);
  if (c?.couple_secret) return c.couple_secret;
  const fresh = crypto.randomBytes(32).toString('hex');
  await db.update(couples).set({ couple_secret: fresh }).where(eq(couples.id, coupleId));
  return fresh;
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      result[k] = v;
    }
  }
  return result;
}

function setSessionCookie(res: Response, rawToken: string, req: Request) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `everus_sid=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${60 * 60 * 24 * 30}`,
  ];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, req: Request) {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const parts = ['everus_sid=', 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function sendError(res: Response, status: number, message: string, err?: unknown) {
  if (err) {
    console.error(`[EverUs API Error] ${message}:`, err);
  }
  res.status(status).json({ error: message });
}

// --- Scalable TTL Cache with Invalidation & Hit/Miss Telemetry ---
interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

class EverUsTtlCache {
  private store = new Map<string, CacheEntry<unknown>>();
  private hits = 0;
  private misses = 0;
  private evictions = 0;
  private readonly maxEntries: number;
  private readonly defaultTtlMs: number;

  constructor(maxEntries = 10000, defaultTtlMs = 15000) {
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
  }

  get<T>(key: string): T | null {
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }
    if (entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      this.misses += 1;
      return null;
    }
    this.hits += 1;
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value as T;
  }

  set<T>(key: string, value: T, ttlMs = this.defaultTtlMs): void {
    if (this.store.size >= this.maxEntries && !this.store.has(key)) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
        this.evictions += 1;
      }
    }
    this.store.set(key, { value, expiresAt: Date.now() + ttlMs });
  }

  del(key: string): void {
    this.store.delete(key);
  }

  delPrefix(prefix: string): void {
    for (const k of this.store.keys()) {
      if (k.startsWith(prefix)) {
        this.store.delete(k);
      }
    }
  }

  getStats() {
    const total = this.hits + this.misses;
    return {
      size: this.store.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRate: total > 0 ? Number(((this.hits / total) * 100).toFixed(1)) : 0,
    };
  }
}

const everUsCache = new EverUsTtlCache(10000, 15000);

function invalidateCoupleCache(coupleId: string, resource?: string) {
  if (!coupleId) return;
  if (resource) {
    everUsCache.del(`couple:${coupleId}:${resource}`);
  } else {
    everUsCache.delPrefix(`couple:${coupleId}:`);
  }
}

// --- Monitoring & Latency Telemetry ---
const serverStartedAt = Date.now();
const latencyWindow: number[] = [];
const httpTelemetry = {
  totalRequests: 0,
  error4xx: 0,
  error5xx: 0,
  activeRequests: 0,
};
let eventLoopLagMs = 0;

function sampleEventLoopLag() {
  const start = performance.now();
  setTimeout(() => {
    eventLoopLagMs = Math.max(0, Number((performance.now() - start).toFixed(2)));
  }, 0).unref();
}

function recordHttpSample(durationMs: number, statusCode: number) {
  httpTelemetry.totalRequests += 1;
  if (statusCode >= 500) httpTelemetry.error5xx += 1;
  else if (statusCode >= 400) httpTelemetry.error4xx += 1;
  latencyWindow.push(durationMs);
  if (latencyWindow.length > 200) latencyWindow.shift();
}

function getHttpMetrics() {
  const sorted = [...latencyWindow].sort((a, b) => a - b);
  const avg = sorted.length ? sorted.reduce((acc, n) => acc + n, 0) / sorted.length : 0;
  const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : 0;
  return {
    ...httpTelemetry,
    avgLatencyMs: Number(avg.toFixed(2)),
    p95LatencyMs: Number(p95.toFixed(2)),
    eventLoopLagMs,
  };
}

// --- Automated Logical Database Backup Engine (SHA-256 Verified & Rotated) ---
const BACKUP_DIR = path.resolve(process.cwd(), 'data', 'backups');
const MAX_BACKUP_SNAPSHOTS = 7;
let backupState: {
  lastBackupAt: string | null;
  lastBackupReason: string | null;
  lastChecksum: string | null;
  lastSizeBytes: number;
  lastRowCount: number;
  snapshotCount: number;
  lastError: string | null;
} = {
  lastBackupAt: null,
  lastBackupReason: null,
  lastChecksum: null,
  lastSizeBytes: 0,
  lastRowCount: 0,
  snapshotCount: 0,
  lastError: null,
};

async function runLogicalDatabaseBackup(reason: 'startup' | 'scheduled' | 'manual') {
  try {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const snapshotData = await withRlsBypass(async () => {
      const [
        userRows,
        coupleRows,
        memberRows,
        taskRows,
        planRows,
        memoryRows,
        dateRows,
        wallpaperRows,
        noteRows,
        spinActRows,
        spinHistRows,
        bucketRows,
        goalRows,
        habitRows,
        gameRows,
      ] = await Promise.all([
        db
          .select({
            id: users.id,
            email: users.email,
            display_name: users.display_name,
            email_verified: users.email_verified,
            created_at: users.created_at,
          })
          .from(users),
        db
          .select({
            id: couples.id,
            name: couples.name,
            start_date: couples.start_date,
            status: couples.status,
            active_wallpaper_id: couples.active_wallpaper_id,
            created_at: couples.created_at,
          })
          .from(couples),
        db.select().from(coupleMembers),
        db.select().from(tasks),
        db.select().from(plans),
        db.select().from(memories),
        db.select().from(specialDates),
        db.select().from(wallpapers),
        db.select().from(coupleNotes),
        db.select().from(spinActivities),
        db.select().from(spinHistory),
        db.select().from(bucketListItems),
        db.select().from(goals),
        db.select().from(habits),
        db.select().from(gameSessions),
      ]);
      return {
        exportedAt: new Date().toISOString(),
        reason,
        tables: {
          users: userRows,
          couples: coupleRows,
          couple_members: memberRows,
          tasks: taskRows,
          plans: planRows,
          memories: memoryRows,
          special_dates: dateRows,
          wallpapers: wallpaperRows,
          couple_notes: noteRows,
          spin_activities: spinActRows,
          spin_history: spinHistRows,
          bucket_list_items: bucketRows,
          goals: goalRows,
          habits: habitRows,
          game_sessions: gameRows,
        },
      };
    });

    const totalRows = Object.values(snapshotData.tables).reduce((acc, arr) => acc + arr.length, 0);
    const jsonBody = JSON.stringify(snapshotData);
    const checksum = crypto.createHash('sha256').update(jsonBody).digest('hex');
    const envelope = JSON.stringify({
      version: 1,
      algorithm: 'sha256',
      checksum,
      totalRows,
      ...snapshotData,
    });

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `everus-backup-${stamp}.json`;
    const finalPath = path.resolve(BACKUP_DIR, filename);
    const tmpPath = path.resolve(BACKUP_DIR, `.tmp-${filename}`);
    if (!finalPath.startsWith(BACKUP_DIR + path.sep)) {
      throw new Error('Invalid backup path');
    }
    fs.writeFileSync(tmpPath, envelope, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, finalPath);

    // Rotate old snapshots beyond MAX_BACKUP_SNAPSHOTS
    const files = fs
      .readdirSync(BACKUP_DIR)
      .filter((f) => f.startsWith('everus-backup-') && f.endsWith('.json'))
      .sort()
      .reverse();
    for (const stale of files.slice(MAX_BACKUP_SNAPSHOTS)) {
      const stalePath = path.resolve(BACKUP_DIR, path.basename(stale));
      if (stalePath.startsWith(BACKUP_DIR + path.sep)) {
        fs.unlinkSync(stalePath);
      }
    }

    backupState = {
      lastBackupAt: snapshotData.exportedAt,
      lastBackupReason: reason,
      lastChecksum: checksum,
      lastSizeBytes: Buffer.byteLength(envelope, 'utf8'),
      lastRowCount: totalRows,
      snapshotCount: Math.min(files.length, MAX_BACKUP_SNAPSHOTS),
      lastError: null,
    };
  } catch (err) {
    backupState.lastError = err instanceof Error ? err.message : 'Backup failed';
    console.warn('[EverUs Backup] Snapshot failed:', err);
  }
}

// --- In-Memory Rate Limiter for Auth Endpoints ---
const authAttempts = new Map<string, { count: number; resetAt: number }>();
function checkRateLimit(key: string, maxAttempts = 25, windowMs = 15 * 60 * 1000): boolean {
  const now = Date.now();
  const entry = authAttempts.get(key);
  if (!entry || entry.resetAt < now) {
    authAttempts.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxAttempts) return false;
  entry.count += 1;
  return true;
}

// --- Scalable Per-Couple WebSocket Room Registry & Connection Management ---
const MAX_SOCKETS_PER_USER = 5;
const WS_RATE_MAX_MSGS = 45;
const WS_RATE_WINDOW_MS = 10_000;
const WS_MAX_BUFFERED_BYTES = 1024 * 1024;

interface ConnectedClient {
  id: string;
  ws: WebSocket;
  userId: string;
  coupleId: string | null;
  subscribedRooms: Set<string>;
  isAlive: boolean;
  msgWindowStart: number;
  msgCount: number;
}

const coupleRooms = new Map<string, Set<ConnectedClient>>();
const userSockets = new Map<string, Set<ConnectedClient>>();
const wsMetrics = {
  totalConnections: 0,
  rejectedConnections: 0,
  rejectedRoomSubscriptions: 0,
  messagesReceived: 0,
  droppedRateLimited: 0,
};

function addClientToRoom(client: ConnectedClient, roomName: string) {
  if (roomName.startsWith('couple:')) {
    const cId = roomName.slice('couple:'.length);
    let cSet = coupleRooms.get(cId);
    if (!cSet) {
      cSet = new Set();
      coupleRooms.set(cId, cSet);
    }
    cSet.add(client);
  }
  client.subscribedRooms.add(roomName);
}

function removeClientFromRoom(client: ConnectedClient, roomName: string) {
  if (roomName.startsWith('couple:')) {
    const cId = roomName.slice('couple:'.length);
    const cSet = coupleRooms.get(cId);
    if (cSet) {
      cSet.delete(client);
      if (cSet.size === 0) coupleRooms.delete(cId);
    }
  }
  client.subscribedRooms.delete(roomName);
}

function registerWsClient(client: ConnectedClient) {
  let uSet = userSockets.get(client.userId);
  if (!uSet) {
    uSet = new Set();
    userSockets.set(client.userId, uSet);
  }
  // Enforce per-user socket cap by closing the oldest stale socket
  while (uSet.size >= MAX_SOCKETS_PER_USER) {
    const oldest = uSet.values().next().value as ConnectedClient | undefined;
    if (!oldest) break;
    uSet.delete(oldest);
    unregisterWsClient(oldest);
    oldest.ws.close(1008, 'Replaced by newer connection');
  }
  uSet.add(client);

  if (client.coupleId) {
    addClientToRoom(client, `couple:${client.coupleId}`);
  }
  addClientToRoom(client, `user:${client.userId}`);
}

function unregisterWsClient(client: ConnectedClient) {
  for (const roomName of [...client.subscribedRooms]) {
    removeClientFromRoom(client, roomName);
  }
  const uSet = userSockets.get(client.userId);
  if (uSet) {
    uSet.delete(client);
    if (uSet.size === 0) userSockets.delete(client.userId);
  }
}

function isUserOnline(userId: string | null | undefined): boolean {
  if (!userId) return false;
  const sockets = userSockets.get(userId);
  if (!sockets) return false;
  for (const client of sockets) {
    if (client.ws.readyState === WebSocket.OPEN) {
      return true;
    }
  }
  return false;
}

function safeWsSend(ws: WebSocket, payload: string) {
  if (ws.readyState !== WebSocket.OPEN) return;
  if (ws.bufferedAmount > WS_MAX_BUFFERED_BYTES) return;
  ws.send(payload);
}

function broadcastToCouple(coupleId: string, event: string, payload: unknown, excludeUserId?: string) {
  invalidateCoupleCache(coupleId);
  const room = coupleRooms.get(coupleId);
  if (!room || room.size === 0) return;
  const message = JSON.stringify({ event, payload, timestamp: new Date().toISOString() });
  for (const client of room) {
    if (client.ws.readyState === WebSocket.OPEN) {
      if (excludeUserId && client.userId === excludeUserId) continue;
      safeWsSend(client.ws, message);
    }
  }
}

function maskGameSessionForUser(row: typeof gameSessions.$inferSelect, viewerUserId: string) {
  try {
    const parsed = JSON.parse(row.state_json || '{}') as Record<string, any>;
    if (row.game_type === 'guess_my_answer') {
      if (parsed.authorId && parsed.authorId !== viewerUserId && !parsed.revealed) {
        parsed.secretAnswer = null;
        parsed.hasSecretAnswer = true;
      }
    } else if (row.game_type === 'know_me_quiz') {
      if (parsed.hostId && parsed.hostId !== viewerUserId && !parsed.revealed) {
        parsed.trueAnswer = null;
        parsed.hasTrueAnswer = true;
      }
    }
    return { ...row, state_json: JSON.stringify(parsed) };
  } catch {
    return row;
  }
}

function broadcastGameToCouple(coupleId: string, row: typeof gameSessions.$inferSelect) {
  invalidateCoupleCache(coupleId);
  const room = coupleRooms.get(coupleId);
  if (!room || room.size === 0) return;
  for (const client of room) {
    if (client.ws.readyState === WebSocket.OPEN) {
      const masked = maskGameSessionForUser(row, client.userId);
      safeWsSend(client.ws, JSON.stringify({ event: 'game:updated', payload: masked, timestamp: new Date().toISOString() }));
    }
  }
}

async function deliverEmailOtp(
  toEmail: string,
  displayName: string,
  code: string,
  purpose: 'verify_email' | 'login_otp' | 'reset_password',
  allowVerifiedSessionPreview = false
): Promise<{ delivered: boolean; provider: 'resend' | 'preview'; previewCode?: string }> {
  const subjectMap = {
    verify_email: 'Verify your EverUs email address',
    login_otp: 'Your EverUs sign-in verification code',
    reset_password: 'Reset your EverUs password',
  };
  const headingMap = {
    verify_email: 'Confirm your EverUs email',
    login_otp: 'Sign in to EverUs',
    reset_password: 'Reset your EverUs password',
  };
  const apiKey = process.env.RESEND_API_KEY?.trim();
  const fromEmail = process.env.EMAIL_FROM?.trim() || 'EverUs <onboarding@resend.dev>';

  if (apiKey) {
    try {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: fromEmail,
          to: [toEmail],
          subject: subjectMap[purpose],
          html: `
            <div style="font-family:sans-serif;max-width:460px;margin:0 auto;padding:24px;background:#fff5f8;border-radius:20px;border:1px solid #fbcfe8;color:#3b1426;">
              <h2 style="margin:0 0 8px;">${headingMap[purpose]}</h2>
              <p style="margin:0 0 18px;">Hi ${displayName || 'there'}, use this single-use 6-digit authentication code within 10 minutes:</p>
              <div style="font-size:32px;font-weight:700;letter-spacing:8px;text-align:center;padding:16px;background:#ffffff;border-radius:14px;border:1px solid #f9a8d4;">${code}</div>
              <p style="margin:18px 0 0;font-size:12px;color:#831843;">EverUs — Two lives. One shared journey.</p>
            </div>
          `,
        }),
      });
      if (resp.ok) {
        return { delivered: true, provider: 'resend' };
      }
      console.warn('Resend API returned non-OK status:', resp.status);
    } catch (err) {
      console.warn('Failed sending email via Resend:', err);
    }
  }

  console.info(`[EverUs Email Auth] ${purpose} code generated for ${toEmail}.`);
  const exposePreview = process.env.NODE_ENV !== 'production' || (purpose === 'verify_email' && allowVerifiedSessionPreview);
  return {
    delivered: false,
    provider: 'preview',
    previewCode: exposePreview ? code : undefined,
  };
}

async function issueEmailOtpRecord(
  userId: string | null,
  email: string,
  purpose: 'verify_email' | 'login_otp' | 'reset_password'
): Promise<string> {
  const code = String(crypto.randomInt(100000, 1000000));
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 10 * 60 * 1000).toISOString();

  await db
    .update(emailVerifications)
    .set({ consumed_at: now.toISOString() })
    .where(and(eq(emailVerifications.email, email), eq(emailVerifications.purpose, purpose), isNull(emailVerifications.consumed_at)));

  await db.insert(emailVerifications).values({
    id: crypto.randomUUID(),
    user_id: userId,
    email,
    purpose,
    code_hash: hashSecret(code),
    attempts: 0,
    expires_at: expiresAt,
    created_at: now.toISOString(),
  });
  return code;
}

async function verifyEmailOtpRecord(
  email: string,
  purpose: 'verify_email' | 'login_otp' | 'reset_password',
  code: string
): Promise<{ ok: true; userId: string | null } | { ok: false; error: string }> {
  const [record] = await db
    .select()
    .from(emailVerifications)
    .where(and(eq(emailVerifications.email, email), eq(emailVerifications.purpose, purpose), isNull(emailVerifications.consumed_at)))
    .orderBy(desc(emailVerifications.created_at))
    .limit(1);

  if (!record) {
    return { ok: false, error: 'No active verification code found. Request a new code.' };
  }
  if (new Date(record.expires_at).getTime() < Date.now()) {
    return { ok: false, error: 'Verification code expired. Please request a fresh code.' };
  }
  if (record.attempts >= 5) {
    return { ok: false, error: 'Too many incorrect code attempts. Request a new code.' };
  }

  const cleanCode = code.replace(/\D/g, '').slice(0, 6);
  if (!verifySecret(cleanCode, record.code_hash)) {
    await db
      .update(emailVerifications)
      .set({ attempts: record.attempts + 1 })
      .where(eq(emailVerifications.id, record.id));
    return { ok: false, error: 'Incorrect 6-digit verification code.' };
  }

  await db
    .update(emailVerifications)
    .set({ consumed_at: new Date().toISOString() })
    .where(eq(emailVerifications.id, record.id));

  return { ok: true, userId: record.user_id || null };
}

async function createNotification(
  coupleId: string,
  targetUserId: string,
  type: string,
  title: string,
  body: string,
  payload: Record<string, unknown> = {}
) {
  try {
    const created = await withRlsBypass(async () => {
      const [pref] = await db.select().from(notificationPreferences).where(eq(notificationPreferences.user_id, targetUserId)).limit(1);
      if (pref && type in pref && (pref as Record<string, unknown>)[type] === 0) return null;

      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      await db.insert(notifications).values({
        id,
        couple_id: coupleId,
        user_id: targetUserId,
        type,
        title,
        body,
        payload_json: JSON.stringify(payload),
        is_read: 0,
        created_at: now,
      });
      return { id, now };
    });

    if (!created) return;
    broadcastToCouple(coupleId, 'notification:new', {
      id: created.id,
      user_id: targetUserId,
      type,
      title,
      body,
      payload,
      is_read: 0,
      created_at: created.now,
    });
  } catch (err) {
    console.warn('Notification insert error:', err);
  }
}

// --- Auth Types & Middleware (Session + Firebase ID Token Verification + Fail-Closed RLS) ---
interface AuthedRequest extends Request {
  auth?: {
    userId: string;
    deviceId: string;
    coupleId: string | null;
    tokenHash: string;
    authMethod: string;
    firebaseVerified: boolean;
    firebaseUid?: string;
  };
}

function isLikelyJwt(token: string | null | undefined): boolean {
  if (!token) return false;
  const parts = token.split('.');
  return parts.length === 3 && parts.every((p) => p.length > 8);
}

function resolveSessionToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    return header.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  if (cookies.everus_sid) {
    return cookies.everus_sid;
  }
  return null;
}

async function verifyFirebaseTokenForUser(
  idToken: string,
  expectedFirebaseUid?: string | null,
  expectedEmail?: string | null
): Promise<{ uid: string; email: string } | null> {
  try {
    const decoded = await adminAuth.verifyIdToken(idToken);
    const decodedEmail = (decoded.email || '').trim().toLowerCase();
    if (expectedFirebaseUid && decoded.uid !== expectedFirebaseUid) {
      return null;
    }
    if (!expectedFirebaseUid && expectedEmail && decodedEmail !== expectedEmail.trim().toLowerCase()) {
      return null;
    }
    return { uid: decoded.uid, email: decodedEmail };
  } catch {
    return null;
  }
}

async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  try {
    const rawToken = resolveSessionToken(req);
    const headerFbToken = typeof req.headers['x-firebase-id-token'] === 'string' ? req.headers['x-firebase-id-token'].trim() : '';

    if (!rawToken && !headerFbToken) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const usedBearer = Boolean(req.headers.authorization?.startsWith('Bearer '));
    if (!usedBearer && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      const customHeader = req.headers['x-requested-with'];
      const origin = req.headers.origin;
      const host = (req.headers['x-forwarded-host'] as string) || req.headers.host || '';
      const originHost = origin ? new URL(origin).host : '';
      if (customHeader !== 'EverUs' && (!originHost || originHost !== host)) {
        res.status(403).json({ error: 'Invalid request origin' });
        return;
      }
    }

    // Mode 1: Direct Firebase ID Token Bearer authentication (JWT in Authorization: Bearer)
    if (rawToken && isLikelyJwt(rawToken)) {
      let decoded: Awaited<ReturnType<typeof adminAuth.verifyIdToken>>;
      try {
        decoded = await adminAuth.verifyIdToken(rawToken);
      } catch {
        res.status(401).json({ error: 'Invalid or expired Firebase ID token' });
        return;
      }
      const fbEmail = (decoded.email || '').trim().toLowerCase();
      const matched = await withRlsBypass(async () => {
        let [u] = await db.select().from(users).where(eq(users.firebase_uid, decoded.uid)).limit(1);
        if (!u && fbEmail) {
          const [byEmail] = await db.select().from(users).where(eq(users.email, fbEmail)).limit(1);
          u = byEmail;
        }
        if (!u) return null;
        const [mem] = await db.select({ couple_id: coupleMembers.couple_id }).from(coupleMembers).where(eq(coupleMembers.user_id, u.id)).limit(1);
        const [dev] = await db.select({ id: devices.id }).from(devices).where(eq(devices.user_id, u.id)).orderBy(desc(devices.last_active_at)).limit(1);
        return { user: u, coupleId: mem?.couple_id || null, deviceId: dev?.id || 'firebase-bearer' };
      });
      if (!matched) {
        res.status(401).json({ error: 'No EverUs account linked to this Firebase token' });
        return;
      }
      req.auth = {
        userId: matched.user.id,
        deviceId: matched.deviceId,
        coupleId: matched.coupleId,
        tokenHash: hashToken(rawToken),
        authMethod: 'firebase',
        firebaseVerified: true,
        firebaseUid: decoded.uid,
      };
      runWithRlsContext({ userId: req.auth.userId, coupleId: req.auth.coupleId, bypass: false }, () => next());
      return;
    }

    // Mode 2: Session token (plus strict Firebase ID token verification for Firebase sessions or whenever X-Firebase-ID-Token is present)
    if (!rawToken) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const tokenHash = hashToken(rawToken);
    const sessionRow = await withRlsBypass(async () => {
      const [row] = await db
        .select({
          user_id: sessions.user_id,
          device_id: sessions.device_id,
          auth_method: sessions.auth_method,
          expires_at: sessions.expires_at,
          couple_id: coupleMembers.couple_id,
          firebase_uid: users.firebase_uid,
          user_email: users.email,
        })
        .from(sessions)
        .innerJoin(users, eq(users.id, sessions.user_id))
        .leftJoin(coupleMembers, eq(coupleMembers.user_id, sessions.user_id))
        .where(eq(sessions.token_hash, tokenHash))
        .limit(1);
      if (!row || new Date(row.expires_at).getTime() < Date.now()) {
        return null;
      }
      await db.update(devices).set({ last_active_at: new Date().toISOString() }).where(eq(devices.id, row.device_id));
      return row;
    });

    if (!sessionRow) {
      res.status(401).json({ error: 'Session expired or invalid' });
      return;
    }

    let firebaseVerified = false;
    let verifiedUid: string | undefined;

    if (headerFbToken) {
      const fbCheck = await verifyFirebaseTokenForUser(headerFbToken, sessionRow.firebase_uid, sessionRow.user_email);
      if (!fbCheck) {
        res.status(401).json({ error: 'Invalid or mismatched Firebase ID token' });
        return;
      }
      firebaseVerified = true;
      verifiedUid = fbCheck.uid;
    } else if (sessionRow.auth_method === 'firebase') {
      res.status(401).json({ error: 'Firebase ID token required for Firebase-authenticated sessions' });
      return;
    }

    req.auth = {
      userId: sessionRow.user_id,
      deviceId: sessionRow.device_id,
      coupleId: sessionRow.couple_id || null,
      tokenHash,
      authMethod: sessionRow.auth_method || 'session',
      firebaseVerified,
      firebaseUid: verifiedUid,
    };

    runWithRlsContext({ userId: req.auth.userId, coupleId: req.auth.coupleId, bypass: false }, () => next());
  } catch (err) {
    sendError(res, 500, 'Authentication verification failed.', err);
  }
}

function requireCouple(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.auth?.coupleId) {
    res.status(403).json({ error: 'No couple space joined yet' });
    return;
  }
  next();
}

async function getPartnerId(coupleId: string, currentUserId: string): Promise<string | null> {
  const [row] = await db
    .select({ user_id: coupleMembers.user_id })
    .from(coupleMembers)
    .where(and(eq(coupleMembers.couple_id, coupleId), ne(coupleMembers.user_id, currentUserId)))
    .limit(1);
  return row?.user_id || null;
}

function sanitizeUser(row: typeof users.$inferSelect | undefined | null) {
  if (!row) return null;
  const { password_hash, recovery_code_hash: _r, ...safe } = row;
  return {
    ...safe,
    has_password: Boolean(password_hash),
  };
}

function sanitizeCouple(row: typeof couples.$inferSelect | undefined | null) {
  if (!row) return null;
  const { pin_hash, couple_secret: _cs, ...rest } = row;
  return {
    ...rest,
    has_pin: Boolean(pin_hash),
  };
}

async function loadAuthBundle(userId: string) {
  const [userRow] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
  const [membership] = await db.select().from(coupleMembers).where(eq(coupleMembers.user_id, userId)).limit(1);
  const [coupleRow] = membership
    ? await db.select().from(couples).where(eq(couples.id, membership.couple_id)).limit(1)
    : [];
  const [partnerRow] = membership
    ? await db
        .select({ user: users })
        .from(coupleMembers)
        .innerJoin(users, eq(users.id, coupleMembers.user_id))
        .where(and(eq(coupleMembers.couple_id, membership.couple_id), ne(coupleMembers.user_id, userId)))
        .limit(1)
    : [];

  let activeWallpaperRow: typeof wallpapers.$inferSelect | null = null;
  if (coupleRow?.active_wallpaper_id) {
    const [wp] = await db.select().from(wallpapers).where(eq(wallpapers.id, coupleRow.active_wallpaper_id)).limit(1);
    activeWallpaperRow = wp || null;
  }

  return {
    userRow,
    coupleRow,
    partnerRow: partnerRow?.user || null,
    activeWallpaperRow,
  };
}

// --- Safe Upload Configuration ---
const upload = multer({
  storage: multer.diskStorage({
    destination: (req: AuthedRequest, _file, cb) => {
      const folder = req.auth?.coupleId || `user_${req.auth?.userId || 'anon'}`;
      const targetDir = path.resolve(UPLOADS_ROOT, folder);
      if (!targetDir.startsWith(UPLOADS_ROOT + path.sep)) {
        cb(new Error('Invalid upload path'), UPLOADS_ROOT);
        return;
      }
      fs.mkdirSync(targetDir, { recursive: true });
      cb(null, targetDir);
    },
    filename: (_req, file, cb) => {
      const safeExt = path.extname(file.originalname).replace(/[^a-zA-Z0-9.]/g, '').slice(0, 10) || '.bin';
      cb(null, `${Date.now()}_${crypto.randomBytes(8).toString('hex')}${safeExt}`);
    },
  }),
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = [
      'image/jpeg',
      'image/png',
      'image/webp',
      'image/gif',
      'video/mp4',
      'video/webm',
      'video/quicktime',
      'audio/webm',
      'audio/mp4',
      'audio/mpeg',
      'audio/ogg',
      'audio/wav',
      'application/pdf',
      'text/plain',
      'application/octet-stream',
    ];
    if (
      allowed.includes(file.mimetype) ||
      file.mimetype.startsWith('image/') ||
      file.mimetype.startsWith('video/') ||
      file.mimetype.startsWith('audio/')
    ) {
      cb(null, true);
    } else {
      cb(new Error('Unsupported file type'));
    }
  },
});

function haversineMeters(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371e3;
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

// --- Express App Setup & Monitoring ---
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '8mb' }));

app.use('/api', (req, res, next) => {
  const start = performance.now();
  httpTelemetry.activeRequests += 1;
  res.on('finish', () => {
    httpTelemetry.activeRequests = Math.max(0, httpTelemetry.activeRequests - 1);
    recordHttpSample(performance.now() - start, res.statusCode);
  });
  next();
});

// Health check with PostgreSQL ping
app.get('/api/health', async (_req, res) => {
  try {
    const start = performance.now();
    await pool.query('SELECT 1');
    const dbLatencyMs = Number((performance.now() - start).toFixed(2));
    res.json({
      ok: true,
      service: 'EverUs',
      db: 'connected',
      dbLatencyMs,
      uptimeSec: Math.floor((Date.now() - serverStartedAt) / 1000),
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    res.status(503).json({
      ok: false,
      service: 'EverUs',
      db: 'disconnected',
      error: err instanceof Error ? err.message : 'DB unreachable',
    });
  }
});

// Authenticated Observability & Scalability Metrics Endpoint
app.get('/api/metrics', requireAuth, (_req: AuthedRequest, res) => {
  const mem = process.memoryUsage();
  res.json({
    service: 'EverUs',
    uptimeSec: Math.floor((Date.now() - serverStartedAt) / 1000),
    memory: {
      rssMb: Number((mem.rss / 1024 / 1024).toFixed(1)),
      heapUsedMb: Number((mem.heapUsed / 1024 / 1024).toFixed(1)),
      heapTotalMb: Number((mem.heapTotal / 1024 / 1024).toFixed(1)),
    },
    http: getHttpMetrics(),
    pool: getPoolMetrics(),
    websockets: {
      activeSockets: Array.from(userSockets.values()).reduce((acc, s) => acc + s.size, 0),
      activeUsers: userSockets.size,
      activeCouples: coupleRooms.size,
      ...wsMetrics,
    },
    cache: everUsCache.getStats(),
    backups: backupState,
    timestamp: new Date().toISOString(),
  });
});

// --- 1. Authentication, Firebase Sign-In & Device Management ---
app.post('/api/auth/register', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`reg:${ip}`, 30)) {
      res.status(429).json({ error: 'Too many registration attempts. Please wait a moment.' });
      return;
    }

    const { email, password, displayName, nickname, bio, publicKeyJwk, encryptedKeyBackup, deviceName, platform } = req.body || {};
    if (typeof email !== 'string' || !email.includes('@') || typeof password !== 'string' || password.length < 6) {
      res.status(400).json({ error: 'Valid email and password (min 6 characters) are required.' });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();
    const cleanName = typeof displayName === 'string' && displayName.trim() ? displayName.trim().slice(0, 40) : cleanEmail.split('@')[0];

    const result = await withRlsBypass(async () => {
      const [existing] = await db.select({ id: users.id }).from(users).where(eq(users.email, cleanEmail)).limit(1);
      if (existing) return { conflict: true as const };

      const userId = crypto.randomUUID();
      const deviceId = crypto.randomUUID();
      const recoveryCode = `EV-${crypto.randomBytes(3).toString('hex').toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const now = new Date().toISOString();
      const rawToken = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      await db.transaction(async (tx) => {
        await tx.insert(users).values({
          id: userId,
          email: cleanEmail,
          password_hash: hashSecret(password),
          display_name: cleanName,
          nickname: typeof nickname === 'string' ? nickname.trim().slice(0, 40) : '',
          bio: typeof bio === 'string' ? bio.trim().slice(0, 200) : '',
          public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : '',
          encrypted_key_backup: typeof encryptedKeyBackup === 'string' ? encryptedKeyBackup : '',
          recovery_code_hash: hashSecret(recoveryCode),
          last_seen_at: now,
          created_at: now,
        });

        await tx.insert(notificationPreferences).values({ user_id: userId });

        await tx.insert(devices).values({
          id: deviceId,
          user_id: userId,
          device_name: typeof deviceName === 'string' && deviceName ? deviceName.slice(0, 60) : 'Primary Mobile Device',
          platform: typeof platform === 'string' && platform ? platform.slice(0, 30) : 'Web / PWA',
          public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : '',
          last_active_at: now,
          created_at: now,
        });

        await tx.insert(sessions).values({
          id: crypto.randomUUID(),
          token_hash: hashToken(rawToken),
          user_id: userId,
          device_id: deviceId,
          auth_method: 'session',
          expires_at: expiresAt,
          created_at: now,
        });
      });

      const otp = await issueEmailOtpRecord(userId, cleanEmail, 'verify_email');
      const emailResult = await deliverEmailOtp(cleanEmail, cleanName, otp, 'verify_email', true);
      const [user] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
      return { conflict: false as const, rawToken, recoveryCode, emailResult, user, deviceId };
    });

    if (result.conflict) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    setSessionCookie(res, result.rawToken, req);
    res.status(201).json({
      token: result.rawToken,
      recoveryCode: result.recoveryCode,
      emailVerification: {
        sent: true,
        provider: result.emailResult.provider,
        previewCode: result.emailResult.previewCode,
      },
      user: sanitizeUser(result.user),
      couple: null,
      partner: null,
      activeWallpaper: null,
      partnerOnline: false,
      deviceId: result.deviceId,
    });
  } catch (err) {
    sendError(res, 500, 'Registration failed.', err);
  }
});

// Firebase Auth (Google Sign-In)
app.post('/api/auth/firebase', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`fb:${ip}`, 30)) {
      res.status(429).json({ error: 'Too many sign-in attempts. Please wait a moment.' });
      return;
    }

    const { idToken, deviceName, platform, publicKeyJwk } = req.body || {};
    if (typeof idToken !== 'string' || !idToken.trim()) {
      res.status(400).json({ error: 'Firebase ID token is required.' });
      return;
    }

    const decoded = await adminAuth.verifyIdToken(idToken);
    const firebaseUid = decoded.uid;
    const email = (decoded.email || `${firebaseUid}@firebase.everus.local`).trim().toLowerCase();
    const displayName = (decoded.name || email.split('@')[0] || 'EverUs Partner').slice(0, 40);
    const picture = typeof decoded.picture === 'string' ? sanitizeSafeMediaPath(decoded.picture) : '';
    const now = new Date().toISOString();

    const result = await withRlsBypass(async () => {
      let [user] = await db.select().from(users).where(eq(users.firebase_uid, firebaseUid)).limit(1);
      if (!user && decoded.email) {
        const [byEmail] = await db.select().from(users).where(eq(users.email, email)).limit(1);
        if (byEmail) {
          await db
            .update(users)
            .set({
              firebase_uid: firebaseUid,
              email_verified: 1,
              avatar_url: byEmail.avatar_url || picture,
              last_seen_at: now,
            })
            .where(eq(users.id, byEmail.id));
          const [refreshed] = await db.select().from(users).where(eq(users.id, byEmail.id)).limit(1);
          user = refreshed;
        }
      }

      if (!user) {
        const userId = crypto.randomUUID();
        const recoveryCode = `EV-${crypto.randomBytes(3).toString('hex').toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        await db.transaction(async (tx) => {
          await tx.insert(users).values({
            id: userId,
            firebase_uid: firebaseUid,
            email,
            password_hash: '',
            display_name: displayName,
            nickname: '',
            bio: '',
            avatar_url: picture,
            public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : '',
            recovery_code_hash: hashSecret(recoveryCode),
            email_verified: decoded.email_verified ? 1 : 1,
            last_seen_at: now,
            created_at: now,
          });
          await tx.insert(notificationPreferences).values({ user_id: userId }).onConflictDoNothing();
        });
        const [created] = await db.select().from(users).where(eq(users.id, userId)).limit(1);
        user = created;
      } else {
        await db.update(users).set({ last_seen_at: now, email_verified: 1 }).where(eq(users.id, user.id));
      }

      const deviceId = crypto.randomUUID();
      const rawToken = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      await db.insert(devices).values({
        id: deviceId,
        user_id: user.id,
        device_name: typeof deviceName === 'string' && deviceName ? deviceName.slice(0, 60) : 'Google Sign-In Device',
        platform: typeof platform === 'string' && platform ? platform.slice(0, 30) : 'Web / PWA',
        public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : user.public_key_jwk || '',
        last_active_at: now,
        created_at: now,
      });

      await db.insert(sessions).values({
        id: crypto.randomUUID(),
        token_hash: hashToken(rawToken),
        user_id: user.id,
        device_id: deviceId,
        auth_method: 'firebase',
        expires_at: expiresAt,
        created_at: now,
      });

      const bundle = await loadAuthBundle(user.id);
      return { rawToken, deviceId, bundle };
    });

    setSessionCookie(res, result.rawToken, req);
    res.json({
      token: result.rawToken,
      user: sanitizeUser(result.bundle.userRow),
      couple: sanitizeCouple(result.bundle.coupleRow),
      partner: sanitizeUser(result.bundle.partnerRow),
      activeWallpaper: result.bundle.activeWallpaperRow,
      partnerOnline: isUserOnline(result.bundle.partnerRow?.id),
      deviceId: result.deviceId,
    });
  } catch (err) {
    sendError(res, 401, 'Google / Firebase sign-in failed.', err);
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`login:${ip}`, 25)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes.' });
      return;
    }

    const { email, password, emailOtp, deviceName, platform, publicKeyJwk } = req.body || {};
    if (typeof email !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    const outcome = await withRlsBypass(async () => {
      const [user] = await db.select().from(users).where(eq(users.email, cleanEmail)).limit(1);
      if (!user || !user.password_hash || !verifySecret(password, user.password_hash)) {
        return { kind: 'invalid' as const };
      }

      if (user.email_2fa_enabled === 1) {
        if (typeof emailOtp !== 'string' || !emailOtp.trim()) {
          const code = await issueEmailOtpRecord(user.id, cleanEmail, 'login_otp');
          const delivery = await deliverEmailOtp(cleanEmail, user.display_name || '', code, 'login_otp');
          return { kind: 'otp_required' as const, delivery };
        }
        const check = await verifyEmailOtpRecord(cleanEmail, 'login_otp', emailOtp);
        if (!check.ok) {
          return { kind: 'otp_error' as const, error: check.error };
        }
      }

      const userId = user.id;
      const deviceId = crypto.randomUUID();
      const now = new Date().toISOString();

      await db
        .update(users)
        .set({
          last_seen_at: now,
          public_key_jwk: publicKeyJwk && !user.public_key_jwk ? JSON.stringify(publicKeyJwk) : user.public_key_jwk,
        })
        .where(eq(users.id, userId));

      await db.insert(devices).values({
        id: deviceId,
        user_id: userId,
        device_name: typeof deviceName === 'string' && deviceName ? deviceName.slice(0, 60) : 'Mobile Browser',
        platform: typeof platform === 'string' && platform ? platform.slice(0, 30) : 'Web / PWA',
        public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : user.public_key_jwk || '',
        last_active_at: now,
        created_at: now,
      });

      const rawToken = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
      await db.insert(sessions).values({
        id: crypto.randomUUID(),
        token_hash: hashToken(rawToken),
        user_id: userId,
        device_id: deviceId,
        auth_method: 'session',
        expires_at: expiresAt,
        created_at: now,
      });

      const bundle = await loadAuthBundle(userId);
      return { kind: 'ok' as const, rawToken, deviceId, bundle };
    });

    if (outcome.kind === 'invalid') {
      res.status(401).json({ error: 'Incorrect email or password.' });
      return;
    }
    if (outcome.kind === 'otp_required') {
      res.json({
        requiresEmailOtp: true,
        email: cleanEmail,
        provider: outcome.delivery.provider,
        previewCode: outcome.delivery.previewCode,
      });
      return;
    }
    if (outcome.kind === 'otp_error') {
      res.status(401).json({ error: outcome.error });
      return;
    }

    setSessionCookie(res, outcome.rawToken, req);
    res.json({
      token: outcome.rawToken,
      user: sanitizeUser(outcome.bundle.userRow),
      couple: sanitizeCouple(outcome.bundle.coupleRow),
      partner: sanitizeUser(outcome.bundle.partnerRow),
      activeWallpaper: outcome.bundle.activeWallpaperRow,
      partnerOnline: isUserOnline(outcome.bundle.partnerRow?.id),
      deviceId: outcome.deviceId,
    });
  } catch (err) {
    sendError(res, 500, 'Sign in failed.', err);
  }
});

app.post('/api/auth/email/send-code', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`emailotp:${ip}`, 20)) {
      res.status(429).json({ error: 'Too many code requests. Please wait a minute.' });
      return;
    }

    const { email, purpose } = req.body || {};
    const allowedPurpose = purpose === 'verify_email' || purpose === 'login_otp' || purpose === 'reset_password' ? purpose : null;
    if (!allowedPurpose) {
      res.status(400).json({ error: 'Invalid verification purpose.' });
      return;
    }

    const outcome = await withRlsBypass(async () => {
      const rawToken = resolveSessionToken(req);
      let authedSessionUser: typeof users.$inferSelect | undefined;
      if (rawToken) {
        const [sess] = await db
          .select()
          .from(sessions)
          .where(eq(sessions.token_hash, hashToken(rawToken)))
          .limit(1);
        if (sess && new Date(sess.expires_at).getTime() >= Date.now()) {
          const [u] = await db.select().from(users).where(eq(users.id, sess.user_id)).limit(1);
          authedSessionUser = u;
        }
      }

      const cleanEmail =
        typeof email === 'string' && email.includes('@')
          ? email.trim().toLowerCase()
          : authedSessionUser
            ? authedSessionUser.email
            : '';

      if (!cleanEmail) {
        return { kind: 'missing_email' as const };
      }

      let targetUser = authedSessionUser;
      if (!targetUser) {
        const [u] = await db.select().from(users).where(eq(users.email, cleanEmail)).limit(1);
        targetUser = u;
      }

      if (!targetUser) {
        return { kind: 'noop' as const };
      }

      const canExposeVerifyPreview =
        allowedPurpose === 'verify_email' &&
        Boolean(authedSessionUser) &&
        authedSessionUser!.email.toLowerCase() === cleanEmail;

      const code = await issueEmailOtpRecord(targetUser.id, cleanEmail, allowedPurpose);
      const delivery = await deliverEmailOtp(cleanEmail, targetUser.display_name || '', code, allowedPurpose, canExposeVerifyPreview);
      return { kind: 'sent' as const, delivery };
    });

    if (outcome.kind === 'missing_email') {
      res.status(400).json({ error: 'Valid email address is required.' });
      return;
    }
    if (outcome.kind === 'noop') {
      res.json({ ok: true, provider: process.env.RESEND_API_KEY ? 'resend' : 'preview' });
      return;
    }

    res.json({
      ok: true,
      delivered: outcome.delivery.delivered,
      provider: outcome.delivery.provider,
      previewCode: outcome.delivery.previewCode,
    });
  } catch (err) {
    sendError(res, 500, 'Could not send verification code.', err);
  }
});

app.post('/api/auth/email/verify', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const { code } = req.body || {};
    if (typeof code !== 'string' || code.replace(/\D/g, '').length !== 6) {
      res.status(400).json({ error: 'Enter the 6-digit code sent to your email.' });
      return;
    }
    const [current] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    const check = await verifyEmailOtpRecord(current.email, 'verify_email', code);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    await db.update(users).set({ email_verified: 1 }).where(eq(users.id, req.auth!.userId));
    const [updated] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (err) {
    sendError(res, 500, 'Could not verify email.', err);
  }
});

app.post('/api/auth/firebase/verify-email', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const { idToken } = req.body || {};
    if (typeof idToken !== 'string' || !idToken.trim()) {
      res.status(400).json({ error: 'Firebase verification token is required.' });
      return;
    }
    const decoded = await adminAuth.verifyIdToken(idToken);
    const tokenEmail = (decoded.email || '').trim().toLowerCase();
    const [current] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    if (!current) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    if (!tokenEmail || tokenEmail !== current.email.toLowerCase()) {
      res.status(403).json({
        error: `Please sign in with ${current.email} via Google to verify this account email.`,
      });
      return;
    }
    await db
      .update(users)
      .set({
        email_verified: 1,
        firebase_uid: current.firebase_uid || decoded.uid,
      })
      .where(eq(users.id, current.id));
    const [updated] = await db.select().from(users).where(eq(users.id, current.id)).limit(1);
    res.json({ ok: true, user: sanitizeUser(updated) });
  } catch (err) {
    sendError(res, 401, 'Could not verify email via Google.', err);
  }
});

app.post('/api/auth/email/login-otp', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`loginotp:${ip}`, 20)) {
      res.status(429).json({ error: 'Too many attempts. Please wait a minute.' });
      return;
    }
    const { email, code, deviceName, platform, publicKeyJwk } = req.body || {};
    if (typeof email !== 'string' || typeof code !== 'string') {
      res.status(400).json({ error: 'Email and 6-digit code are required.' });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();

    const outcome = await withRlsBypass(async () => {
      const [user] = await db.select().from(users).where(eq(users.email, cleanEmail)).limit(1);
      if (!user) return { kind: 'invalid' as const, error: 'Invalid email or verification code.' };
      const check = await verifyEmailOtpRecord(cleanEmail, 'login_otp', code);
      if (!check.ok) return { kind: 'invalid' as const, error: check.error };

      const userId = user.id;
      const deviceId = crypto.randomUUID();
      const now = new Date().toISOString();
      await db.update(users).set({ email_verified: 1, last_seen_at: now }).where(eq(users.id, userId));

      await db.insert(devices).values({
        id: deviceId,
        user_id: userId,
        device_name: typeof deviceName === 'string' && deviceName ? deviceName.slice(0, 60) : 'Mobile Browser',
        platform: typeof platform === 'string' && platform ? platform.slice(0, 30) : 'Web / PWA',
        public_key_jwk: publicKeyJwk ? JSON.stringify(publicKeyJwk) : user.public_key_jwk || '',
        last_active_at: now,
        created_at: now,
      });

      const rawToken = crypto.randomBytes(32).toString('hex');
      const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
      await db.insert(sessions).values({
        id: crypto.randomUUID(),
        token_hash: hashToken(rawToken),
        user_id: userId,
        device_id: deviceId,
        auth_method: 'session',
        expires_at: expiresAt,
        created_at: now,
      });

      const bundle = await loadAuthBundle(userId);
      return { kind: 'ok' as const, rawToken, deviceId, bundle };
    });

    if (outcome.kind === 'invalid') {
      res.status(401).json({ error: outcome.error });
      return;
    }

    setSessionCookie(res, outcome.rawToken, req);
    res.json({
      token: outcome.rawToken,
      user: sanitizeUser(outcome.bundle.userRow),
      couple: sanitizeCouple(outcome.bundle.coupleRow),
      partner: sanitizeUser(outcome.bundle.partnerRow),
      activeWallpaper: outcome.bundle.activeWallpaperRow,
      partnerOnline: isUserOnline(outcome.bundle.partnerRow?.id),
      deviceId: outcome.deviceId,
    });
  } catch (err) {
    sendError(res, 500, 'Email sign-in failed.', err);
  }
});

app.post('/api/auth/email/2fa-toggle', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const { enabled } = req.body || {};
    const [current] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    if (enabled && current.email_verified !== 1) {
      res.status(400).json({ error: 'Verify your email address first before enabling Email 2FA.' });
      return;
    }
    await db.update(users).set({ email_2fa_enabled: enabled ? 1 : 0 }).where(eq(users.id, req.auth!.userId));
    const [updated] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    res.json({ user: sanitizeUser(updated) });
  } catch (err) {
    sendError(res, 500, 'Could not update 2FA settings.', err);
  }
});

app.post('/api/auth/recover-email', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`recemail:${ip}`, 15)) {
      res.status(429).json({ error: 'Too many recovery attempts.' });
      return;
    }
    const { email, code, newPassword } = req.body || {};
    if (typeof email !== 'string' || typeof code !== 'string' || typeof newPassword !== 'string' || newPassword.length < 6) {
      res.status(400).json({ error: 'Email, 6-digit code, and new password (min 6 chars) are required.' });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();
    const outcome = await withRlsBypass(async () => {
      const [user] = await db.select().from(users).where(eq(users.email, cleanEmail)).limit(1);
      if (!user) return { ok: false as const, error: 'Invalid email or verification code.' };
      const check = await verifyEmailOtpRecord(cleanEmail, 'reset_password', code);
      if (!check.ok) return { ok: false as const, error: check.error };
      await db.update(users).set({ password_hash: hashSecret(newPassword), email_verified: 1 }).where(eq(users.id, user.id));
      return { ok: true as const };
    });
    if (!outcome.ok) {
      res.status(401).json({ error: outcome.error });
      return;
    }
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Password reset failed.', err);
  }
});

app.post('/api/auth/recover', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`rec:${ip}`, 15)) {
      res.status(429).json({ error: 'Too many recovery attempts.' });
      return;
    }
    const { email, recoveryCode, newPassword } = req.body || {};
    if (typeof email !== 'string' || typeof recoveryCode !== 'string' || typeof newPassword !== 'string' || newPassword.length < 6) {
      res.status(400).json({ error: 'Email, recovery code, and new password (min 6 chars) are required.' });
      return;
    }
    const outcome = await withRlsBypass(async () => {
      const [user] = await db.select().from(users).where(eq(users.email, email.trim().toLowerCase())).limit(1);
      if (!user || !verifySecret(recoveryCode.trim().toUpperCase(), user.recovery_code_hash)) {
        return { ok: false as const };
      }
      const nextRecovery = `EV-${crypto.randomBytes(3).toString('hex').toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      await db
        .update(users)
        .set({ password_hash: hashSecret(newPassword), recovery_code_hash: hashSecret(nextRecovery) })
        .where(eq(users.id, user.id));
      return { ok: true as const, nextRecovery };
    });
    if (!outcome.ok) {
      res.status(401).json({ error: 'Invalid email or recovery code.' });
      return;
    }
    res.json({ ok: true, newRecoveryCode: outcome.nextRecovery });
  } catch (err) {
    sendError(res, 500, 'Account recovery failed.', err);
  }
});

app.post('/api/auth/logout', requireAuth, async (req: AuthedRequest, res) => {
  try {
    await db.delete(sessions).where(eq(sessions.token_hash, req.auth!.tokenHash));
    clearSessionCookie(res, req);
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Sign out failed.', err);
  }
});

app.get('/api/auth/me', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const now = new Date().toISOString();
    await db.update(users).set({ last_seen_at: now }).where(eq(users.id, req.auth!.userId));
    const bundle = await loadAuthBundle(req.auth!.userId);
    if (!bundle.userRow) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    const userDevices = await db
      .select({
        id: devices.id,
        device_name: devices.device_name,
        platform: devices.platform,
        last_active_at: devices.last_active_at,
        created_at: devices.created_at,
      })
      .from(devices)
      .where(eq(devices.user_id, req.auth!.userId))
      .orderBy(desc(devices.last_active_at));

    const [prefs] = await db.select().from(notificationPreferences).where(eq(notificationPreferences.user_id, req.auth!.userId)).limit(1);

    res.json({
      user: sanitizeUser(bundle.userRow),
      couple: sanitizeCouple(bundle.coupleRow),
      partner: sanitizeUser(bundle.partnerRow),
      activeWallpaper: bundle.activeWallpaperRow,
      partnerOnline: isUserOnline(bundle.partnerRow?.id),
      devices: userDevices,
      notificationPreferences: prefs,
      currentDeviceId: req.auth!.deviceId,
    });
  } catch (err) {
    sendError(res, 500, 'Could not load profile.', err);
  }
});

app.patch('/api/profile', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const {
      display_name,
      nickname,
      bio,
      avatar_url,
      dark_mode,
      mood_status,
      public_key_jwk,
      encrypted_key_backup,
      personal_wallpaper_url,
      personal_wallpaper_config_json,
    } = req.body || {};
    const [current] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    if (!current) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    let nextPersonalWpUrl = current.personal_wallpaper_url || '';
    if (typeof personal_wallpaper_url === 'string') {
      nextPersonalWpUrl = sanitizeSafeWallpaperPath(personal_wallpaper_url);
    }

    let nextPersonalWpCfg = current.personal_wallpaper_config_json || '{}';
    if (typeof personal_wallpaper_config_json === 'string' && personal_wallpaper_config_json.length <= 4000) {
      try {
        JSON.parse(personal_wallpaper_config_json);
        nextPersonalWpCfg = personal_wallpaper_config_json;
      } catch {
        // Ignore invalid JSON config
      }
    }

    const nextAvatarUrl =
      typeof avatar_url === 'string'
        ? avatar_url.trim() === ''
          ? ''
          : sanitizeSafeMediaPath(avatar_url) || current.avatar_url
        : current.avatar_url;

    await db
      .update(users)
      .set({
        display_name: typeof display_name === 'string' && display_name.trim() ? display_name.trim().slice(0, 40) : current.display_name,
        nickname: typeof nickname === 'string' ? nickname.trim().slice(0, 40) : current.nickname,
        bio: typeof bio === 'string' ? bio.trim().slice(0, 200) : current.bio,
        avatar_url: nextAvatarUrl,
        dark_mode: typeof dark_mode === 'boolean' ? (dark_mode ? 1 : 0) : current.dark_mode,
        mood_status: typeof mood_status === 'string' ? mood_status.trim().slice(0, 60) : current.mood_status || '',
        public_key_jwk: public_key_jwk ? JSON.stringify(public_key_jwk) : current.public_key_jwk,
        encrypted_key_backup: typeof encrypted_key_backup === 'string' ? encrypted_key_backup : current.encrypted_key_backup,
        personal_wallpaper_url: nextPersonalWpUrl,
        personal_wallpaper_config_json: nextPersonalWpCfg,
      })
      .where(eq(users.id, req.auth!.userId));

    const [updated] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    if (req.auth!.coupleId) {
      broadcastToCouple(req.auth!.coupleId, 'couple:updated', { reason: 'profile' });
    }
    res.json({ user: sanitizeUser(updated) });
  } catch (err) {
    sendError(res, 500, 'Could not update profile.', err);
  }
});

app.delete('/api/devices/:deviceId', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const deviceId = String(req.params.deviceId || '');
    await db.delete(sessions).where(and(eq(sessions.user_id, req.auth!.userId), eq(sessions.device_id, deviceId)));
    await db.delete(devices).where(and(eq(devices.user_id, req.auth!.userId), eq(devices.id, deviceId)));
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not revoke device.', err);
  }
});

app.patch('/api/notifications/preferences', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const [current] = await db.select().from(notificationPreferences).where(eq(notificationPreferences.user_id, req.auth!.userId)).limit(1);
    const val = (k: keyof typeof notificationPreferences.$inferSelect) =>
      typeof req.body?.[k] === 'boolean' ? (req.body[k] ? 1 : 0) : Number(current?.[k] ?? 1);

    await db
      .update(notificationPreferences)
      .set({
        messages: val('messages'),
        love: val('love'),
        tasks: val('tasks'),
        memories: val('memories'),
        dates: val('dates'),
        plans: val('plans'),
        games: val('games'),
        location: val('location'),
        wallpapers: val('wallpapers'),
        notes: val('notes'),
        spin: val('spin'),
        bucket: val('bucket'),
      })
      .where(eq(notificationPreferences.user_id, req.auth!.userId));

    const [updated] = await db.select().from(notificationPreferences).where(eq(notificationPreferences.user_id, req.auth!.userId)).limit(1);
    res.json({ notificationPreferences: updated });
  } catch (err) {
    sendError(res, 500, 'Could not update notification preferences.', err);
  }
});

// --- 2. Couple Space Creation, Single-Use Invites & 2-Member Enforcement ---
function buildInviteUrl(req: Request, code: string): string {
  const forwardedHost = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim();
  const host = forwardedHost || req.headers.host || '';
  const forwardedProto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim();
  const proto = forwardedProto || req.protocol || 'https';
  const envAppUrl = process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL' ? process.env.APP_URL.replace(/\/+$/, '') : '';
  const origin = host ? `${proto}://${host}` : envAppUrl;
  return origin ? `${origin}/?invite=${encodeURIComponent(code)}` : `/?invite=${encodeURIComponent(code)}`;
}

app.get('/api/couple/invitation/check', async (req, res) => {
  try {
    const ip = req.ip || 'unknown';
    if (!checkRateLimit(`invcheck:${ip}`, 30)) {
      res.status(429).json({ valid: false, error: 'Too many checks. Please wait a moment.' });
      return;
    }
    const raw = typeof req.query.code === 'string' ? req.query.code.trim().toUpperCase() : '';
    if (!raw) {
      res.status(400).json({ valid: false, error: 'Invitation code is required.' });
      return;
    }

    const check = await withRlsBypass(async () => {
      const [invite] = await db
        .select({
          id: invitations.id,
          couple_id: invitations.couple_id,
          code: invitations.code,
          expires_at: invitations.expires_at,
          used_at: invitations.used_at,
          couple_name: couples.name,
          inviter_name: users.display_name,
        })
        .from(invitations)
        .innerJoin(couples, eq(couples.id, invitations.couple_id))
        .innerJoin(users, eq(users.id, invitations.created_by))
        .where(eq(invitations.code, raw))
        .limit(1);

      if (!invite) return { status: 404, body: { valid: false, error: 'Invitation code not found.' } };
      if (invite.used_at) return { status: 410, body: { valid: false, error: 'This invitation code has already been used.' } };
      if (new Date(invite.expires_at).getTime() < Date.now()) {
        return { status: 410, body: { valid: false, error: 'This invitation code has expired. Ask your partner to tap Regenerate.' } };
      }

      const [countRow] = await db
        .select({ c: sql<number>`cast(count(*) as int)` })
        .from(coupleMembers)
        .where(eq(coupleMembers.couple_id, invite.couple_id));

      if ((countRow?.c || 0) >= 2) {
        return { status: 403, body: { valid: false, error: 'This couple space already has two partners.' } };
      }

      return {
        status: 200,
        body: {
          valid: true,
          code: raw,
          coupleName: invite.couple_name || 'Our EverUs Space',
          inviterName: invite.inviter_name || 'Your partner',
          expiresAt: invite.expires_at,
        },
      };
    });

    res.status(check.status).json(check.body);
  } catch (err) {
    sendError(res, 500, 'Could not verify invitation.', err);
  }
});

app.post('/api/couple/create', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (req.auth!.coupleId) {
      res.status(409).json({ error: 'You already belong to a couple space.' });
      return;
    }

    const { name, startDate, pin, starterWallpaperUrl } = req.body || {};
    if (typeof startDate !== 'string' || !startDate) {
      res.status(400).json({ error: 'Relationship start date is required.' });
      return;
    }
    if (typeof pin !== 'string' || !/^\d{4,6}$/.test(pin)) {
      res.status(400).json({ error: 'Shared app-lock PIN must be 4 to 6 digits.' });
      return;
    }

    const cleanStarterWp = sanitizeSafeWallpaperPath(starterWallpaperUrl);
    const coupleId = crypto.randomUUID();
    const inviteId = crypto.randomUUID();
    const code = `LOVE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
    const coupleSecret = crypto.randomBytes(32).toString('hex');
    const wpId = cleanStarterWp ? crypto.randomUUID() : null;

    const coupleRow = await withRlsBypass(async () => {
      await db.transaction(async (tx) => {
        await tx.insert(couples).values({
          id: coupleId,
          name: typeof name === 'string' && name.trim() ? name.trim().slice(0, 50) : 'Our EverUs Space',
          start_date: startDate,
          pin_hash: hashSecret(pin),
          status: 'pending',
          active_wallpaper_id: wpId,
          couple_secret: coupleSecret,
          created_at: now,
        });

        await tx.insert(coupleMembers).values({
          couple_id: coupleId,
          user_id: req.auth!.userId,
          role: 'creator',
          joined_at: now,
        });

        await tx.insert(invitations).values({
          id: inviteId,
          couple_id: coupleId,
          code,
          created_by: req.auth!.userId,
          expires_at: expiresAt,
          created_at: now,
        });

        await tx.insert(specialDates).values({
          id: crypto.randomUUID(),
          couple_id: coupleId,
          title: 'Our Anniversary',
          date_value: startDate,
          category: 'anniversary',
          recurring_yearly: 1,
          reminder_days_before: 7,
          notes: 'Our beginning together',
          created_by: req.auth!.userId,
          created_at: now,
        });

        await tx.insert(locationPreferences).values({
          user_id: req.auth!.userId,
          couple_id: coupleId,
          is_sharing: 0,
          is_paused: 0,
          arrival_alerts_enabled: 1,
          updated_at: now,
        });

        if (wpId && cleanStarterWp) {
          await tx.insert(wallpapers).values({
            id: wpId,
            couple_id: coupleId,
            created_by: req.auth!.userId,
            title: 'Our Starter Wallpaper',
            background_url: cleanStarterWp,
            template_id: 'romantic-clock',
            config_json: JSON.stringify({
              customText: 'Two lives. One shared journey.',
              showClock: true,
              showDuration: true,
              showSpecialCountdown: true,
              showHearts: true,
              fontFamily: 'Fraunces',
              textColor: '#ffffff',
              widgetPosition: 'center',
              overlayTint: 22,
            }),
            status: 'approved',
            created_at: now,
          });
        }
      });
      const [row] = await db.select().from(couples).where(eq(couples.id, coupleId)).limit(1);
      return row;
    });

    const inviteUrl = buildInviteUrl(req, code);
    const qrDataUrl = await QRCode.toDataURL(inviteUrl, {
      width: 240,
      margin: 2,
      color: { dark: '#be185d', light: '#fff5f8' },
    });

    res.status(201).json({
      couple: sanitizeCouple(coupleRow),
      invitation: { code, inviteUrl, expires_at: expiresAt, qrDataUrl },
    });
  } catch (err) {
    sendError(res, 500, 'Could not create couple space.', err);
  }
});

app.get('/api/couple/invitation', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const [countRow] = await db
      .select({ c: sql<number>`cast(count(*) as int)` })
      .from(coupleMembers)
      .where(eq(coupleMembers.couple_id, req.auth!.coupleId!));

    if ((countRow?.c || 0) >= 2) {
      res.json({ paired: true, invitation: null });
      return;
    }

    const nowIso = new Date().toISOString();
    let [invite] = await db
      .select()
      .from(invitations)
      .where(
        and(
          eq(invitations.couple_id, req.auth!.coupleId!),
          isNull(invitations.used_at),
          gt(invitations.expires_at, nowIso)
        )
      )
      .orderBy(desc(invitations.created_at))
      .limit(1);

    if (!invite) {
      const code = `LOVE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
      const [inserted] = await db
        .insert(invitations)
        .values({
          id: crypto.randomUUID(),
          couple_id: req.auth!.coupleId!,
          code,
          created_by: req.auth!.userId,
          expires_at: expiresAt,
          created_at: nowIso,
        })
        .returning();
      invite = inserted;
    }

    const inviteUrl = buildInviteUrl(req, invite.code);
    const qrDataUrl = await QRCode.toDataURL(inviteUrl, {
      width: 240,
      margin: 2,
      color: { dark: '#be185d', light: '#fff5f8' },
    });

    res.json({
      paired: false,
      invitation: {
        code: invite.code,
        inviteUrl,
        expires_at: invite.expires_at,
        qrDataUrl,
      },
    });
  } catch (err) {
    sendError(res, 500, 'Could not fetch invitation.', err);
  }
});

app.post('/api/couple/invitation/regenerate', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const [countRow] = await db
      .select({ c: sql<number>`cast(count(*) as int)` })
      .from(coupleMembers)
      .where(eq(coupleMembers.couple_id, req.auth!.coupleId!));

    if ((countRow?.c || 0) >= 2) {
      res.status(409).json({ error: 'This couple space is already paired with two partners.' });
      return;
    }
    const code = `LOVE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const now = new Date().toISOString();
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();

    await db
      .update(invitations)
      .set({ expires_at: now })
      .where(and(eq(invitations.couple_id, req.auth!.coupleId!), isNull(invitations.used_at)));

    await db.insert(invitations).values({
      id: crypto.randomUUID(),
      couple_id: req.auth!.coupleId!,
      code,
      created_by: req.auth!.userId,
      expires_at: expiresAt,
      created_at: now,
    });

    const inviteUrl = buildInviteUrl(req, code);
    const qrDataUrl = await QRCode.toDataURL(inviteUrl, {
      width: 240,
      margin: 2,
      color: { dark: '#be185d', light: '#fff5f8' },
    });
    res.json({ invitation: { code, inviteUrl, expires_at: expiresAt, qrDataUrl } });
  } catch (err) {
    sendError(res, 500, 'Could not regenerate invite code.', err);
  }
});

app.post('/api/couple/join', requireAuth, async (req: AuthedRequest, res) => {
  if (req.auth!.coupleId) {
    res.status(409).json({ error: 'Your account is already paired in a couple space.' });
    return;
  }
  const { code } = req.body || {};
  if (typeof code !== 'string' || !code.trim()) {
    res.status(400).json({ error: 'Invitation code is required.' });
    return;
  }

  const cleanCode = code.trim().toUpperCase();
  const now = new Date().toISOString();

  try {
    const joined = await withRlsBypass(async () => {
      const joinedCoupleId = await db.transaction(async (tx) => {
        const [invite] = await tx.select().from(invitations).where(eq(invitations.code, cleanCode)).limit(1);
        if (!invite) throw new Error('INVALID_CODE');
        if (invite.used_at) throw new Error('ALREADY_USED');
        if (new Date(invite.expires_at).getTime() < Date.now()) throw new Error('EXPIRED');

        const coupleId = invite.couple_id;
        await tx.select({ id: couples.id }).from(couples).where(eq(couples.id, coupleId)).for('update');

        const [countRow] = await tx
          .select({ c: sql<number>`cast(count(*) as int)` })
          .from(coupleMembers)
          .where(eq(coupleMembers.couple_id, coupleId));

        if ((countRow?.c || 0) >= 2) throw new Error('SPACE_FULL');

        await tx.insert(coupleMembers).values({
          couple_id: coupleId,
          user_id: req.auth!.userId,
          role: 'partner',
          joined_at: now,
        });

        await tx
          .update(invitations)
          .set({ used_by: req.auth!.userId, used_at: now })
          .where(eq(invitations.id, invite.id));

        await tx.update(couples).set({ status: 'active' }).where(eq(couples.id, coupleId));

        await tx
          .insert(locationPreferences)
          .values({
            user_id: req.auth!.userId,
            couple_id: coupleId,
            is_sharing: 0,
            is_paused: 0,
            arrival_alerts_enabled: 1,
            updated_at: now,
          })
          .onConflictDoNothing();

        return coupleId;
      });

      const [coupleRow] = await db.select().from(couples).where(eq(couples.id, joinedCoupleId)).limit(1);
      const [partnerJoin] = await db
        .select({ user: users })
        .from(coupleMembers)
        .innerJoin(users, eq(users.id, coupleMembers.user_id))
        .where(and(eq(coupleMembers.couple_id, joinedCoupleId), ne(coupleMembers.user_id, req.auth!.userId)))
        .limit(1);
      const [joiner] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);

      let activeWallpaperRow: typeof wallpapers.$inferSelect | null = null;
      if (coupleRow?.active_wallpaper_id) {
        const [wp] = await db.select().from(wallpapers).where(eq(wallpapers.id, coupleRow.active_wallpaper_id)).limit(1);
        activeWallpaperRow = wp || null;
      }

      return { joinedCoupleId, coupleRow, partnerJoin, joiner, activeWallpaperRow };
    });

    if (joined.partnerJoin?.user) {
      await createNotification(
        joined.joinedCoupleId,
        joined.partnerJoin.user.id,
        'love',
        'Your partner joined EverUs!',
        `${joined.joiner?.display_name || 'Your partner'} paired with your private couple space.`
      );
    }
    broadcastToCouple(joined.joinedCoupleId, 'couple:updated', { reason: 'paired' });

    res.json({
      couple: sanitizeCouple(joined.coupleRow),
      partner: sanitizeUser(joined.partnerJoin?.user),
      activeWallpaper: joined.activeWallpaperRow,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg === 'INVALID_CODE') res.status(404).json({ error: 'Invitation code not found.' });
    else if (msg === 'ALREADY_USED') res.status(410).json({ error: 'This invitation code has already been used.' });
    else if (msg === 'EXPIRED') res.status(410).json({ error: 'This invitation code has expired.' });
    else if (msg === 'SPACE_FULL') res.status(403).json({ error: 'This couple space already has two partners.' });
    else sendError(res, 500, 'Could not join couple space.', err);
  }
});

app.patch('/api/couple', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { name, start_date } = req.body || {};
    const coupleId = req.auth!.coupleId!;
    const [current] = await db.select().from(couples).where(eq(couples.id, coupleId)).limit(1);
    if (!current) {
      res.status(404).json({ error: 'Couple space not found.' });
      return;
    }

    const nextName = typeof name === 'string' && name.trim() ? name.trim().slice(0, 60) : current.name;
    const nextDate = typeof start_date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(start_date) ? start_date : current.start_date;

    await db.transaction(async (tx) => {
      await tx.update(couples).set({ name: nextName, start_date: nextDate }).where(eq(couples.id, coupleId));

      if (nextDate !== current.start_date) {
        const [existingAnniv] = await tx
          .select()
          .from(specialDates)
          .where(and(eq(specialDates.couple_id, coupleId), eq(specialDates.category, 'anniversary')))
          .orderBy(asc(specialDates.created_at))
          .limit(1);

        if (existingAnniv) {
          await tx
            .update(specialDates)
            .set({ date_value: nextDate })
            .where(eq(specialDates.id, existingAnniv.id));
        } else {
          await tx.insert(specialDates).values({
            id: crypto.randomUUID(),
            couple_id: coupleId,
            title: 'Our Anniversary',
            date_value: nextDate,
            category: 'anniversary',
            recurring_yearly: 1,
            reminder_days_before: 7,
            notes: 'Our beginning together',
            created_by: req.auth!.userId,
            created_at: new Date().toISOString(),
          });
        }
      }
    });

    const [updated] = await db.select().from(couples).where(eq(couples.id, coupleId)).limit(1);
    broadcastToCouple(coupleId, 'couple:updated', { reason: 'details' });
    broadcastToCouple(coupleId, 'date:updated', { reason: 'anniversary' });
    res.json({ couple: sanitizeCouple(updated) });
  } catch (err) {
    sendError(res, 500, 'Could not update couple details.', err);
  }
});

// Verified Couple + Personal Backup Download (strictly scoped by RLS & ownership)
app.get('/api/couple/backup', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const userId = req.auth!.userId;
    const bundle = await loadAuthBundle(userId);
    const coupleSecret = await ensureCoupleSecret(coupleId);

    const [
      taskList,
      planList,
      memList,
      dateList,
      wpList,
      noteRows,
      spinActs,
      spinHist,
      bucketItems,
      goalList,
      habitList,
      savedVerseList,
      personalAiList,
      chatRows,
    ] = await Promise.all([
      db.select().from(tasks).where(eq(tasks.couple_id, coupleId)),
      db.select().from(plans).where(eq(plans.couple_id, coupleId)),
      db.select().from(memories).where(eq(memories.couple_id, coupleId)),
      db.select().from(specialDates).where(eq(specialDates.couple_id, coupleId)),
      db.select().from(wallpapers).where(eq(wallpapers.couple_id, coupleId)),
      db.select().from(coupleNotes).where(eq(coupleNotes.couple_id, coupleId)),
      db.select().from(spinActivities).where(eq(spinActivities.couple_id, coupleId)),
      db.select().from(spinHistory).where(eq(spinHistory.couple_id, coupleId)),
      db.select().from(bucketListItems).where(eq(bucketListItems.couple_id, coupleId)),
      db.select().from(goals).where(eq(goals.couple_id, coupleId)),
      db.select().from(habits).where(eq(habits.couple_id, coupleId)),
      db.select().from(savedVerses).where(eq(savedVerses.couple_id, coupleId)),
      db.select().from(aiMessages).where(eq(aiMessages.user_id, userId)),
      db
        .select()
        .from(encryptedMessages)
        .where(eq(encryptedMessages.couple_id, coupleId))
        .orderBy(asc(encryptedMessages.created_at)),
    ]);

    const visibleNotes = noteRows
      .filter((row) => row.author_id === userId || (row.is_draft === 0 && !isNoteScheduledLocked(row)))
      .map((row) => formatNoteForViewer(row, userId));

    const payload = {
      service: 'EverUs',
      exportedAt: new Date().toISOString(),
      exportedByUserId: userId,
      user: sanitizeUser(bundle.userRow),
      couple: sanitizeCouple(bundle.coupleRow),
      partner: sanitizeUser(bundle.partnerRow),
      data: {
        tasks: taskList,
        plans: planList,
        memories: memList,
        specialDates: dateList,
        wallpapers: wpList,
        notes: visibleNotes,
        spinActivities: spinActs,
        spinHistory: spinHist,
        bucketList: bucketItems,
        goals: goalList,
        habits: habitList,
        savedVerses: savedVerseList,
        personalAiMessages: personalAiList,
        messages: chatRows.map((m) => formatMessageWithDecryption(m, null, coupleSecret)),
      },
    };
    const bodyStr = JSON.stringify(payload, null, 2);
    const checksum = crypto.createHash('sha256').update(bodyStr).digest('hex');

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="everus-backup-${new Date().toISOString().slice(0, 10)}.json"`);
    res.send(JSON.stringify({ checksum, algorithm: 'sha256', ...payload }, null, 2));
  } catch (err) {
    sendError(res, 500, 'Could not generate couple backup.', err);
  }
});

// --- 3. Shared App Lock PIN Verification & Update ---
app.post('/api/couple/pin/verify', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { pin } = req.body || {};
    if (typeof pin !== 'string' || !/^\d{4,6}$/.test(pin)) {
      res.status(400).json({ error: 'Enter your 4 to 6 digit EverUs PIN.' });
      return;
    }

    const [couple] = await db.select().from(couples).where(eq(couples.id, req.auth!.coupleId!)).limit(1);
    if (!couple) {
      res.status(404).json({ error: 'Couple space not found.' });
      return;
    }

    if (couple.pin_locked_until && new Date(couple.pin_locked_until).getTime() > Date.now()) {
      const mins = Math.ceil((new Date(couple.pin_locked_until).getTime() - Date.now()) / 60000);
      res.status(429).json({ error: `PIN temporarily locked after too many attempts. Try again in ${mins} min or recover via account.` });
      return;
    }

    if (!verifySecret(pin, couple.pin_hash)) {
      const nextAttempts = couple.pin_failed_attempts + 1;
      const lockedUntil = nextAttempts >= 5 ? new Date(Date.now() + 10 * 60 * 1000).toISOString() : null;
      await db
        .update(couples)
        .set({
          pin_failed_attempts: nextAttempts >= 5 ? 0 : nextAttempts,
          pin_locked_until: lockedUntil,
        })
        .where(eq(couples.id, couple.id));

      res.status(401).json({
        error: lockedUntil
          ? 'Too many incorrect PIN attempts. App lock paused for 10 minutes.'
          : `Incorrect PIN (${5 - nextAttempts} attempts left).`,
      });
      return;
    }

    await db.update(couples).set({ pin_failed_attempts: 0, pin_locked_until: null }).where(eq(couples.id, couple.id));
    res.json({ unlocked: true });
  } catch (err) {
    sendError(res, 500, 'Could not verify PIN.', err);
  }
});

app.post('/api/couple/pin/update', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { accountPassword, confirmEmail, newPin } = req.body || {};
    if (typeof newPin !== 'string' || !/^\d{4,6}$/.test(newPin)) {
      res.status(400).json({ error: 'A 4–6 digit PIN is required.' });
      return;
    }
    const [user] = await db.select().from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    if (!user) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }

    if (req.auth!.authMethod === 'firebase' && !req.auth!.firebaseVerified) {
      res.status(401).json({ error: 'Fresh Firebase ID token verification is required.' });
      return;
    }

    if (user.password_hash) {
      if (typeof accountPassword !== 'string' || !verifySecret(accountPassword, user.password_hash)) {
        res.status(401).json({ error: 'Individual account password verification failed.' });
        return;
      }
    } else {
      if (typeof confirmEmail !== 'string' || confirmEmail.trim().toLowerCase() !== user.email.toLowerCase()) {
        res.status(401).json({ error: 'Confirm your Google account email to reset the shared PIN.' });
        return;
      }
    }

    await db
      .update(couples)
      .set({ pin_hash: hashSecret(newPin), pin_failed_attempts: 0, pin_locked_until: null })
      .where(eq(couples.id, req.auth!.coupleId!));

    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      await createNotification(
        req.auth!.coupleId!,
        partnerId,
        'love',
        'Shared App PIN Updated',
        `${user.display_name} updated your shared EverUs app-lock PIN.`
      );
    }
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not update shared PIN.', err);
  }
});

// --- 4. Private Media Upload & Serving ---
app.post('/api/uploads', requireAuth, upload.single('file'), async (req: AuthedRequest, res) => {
  try {
    if (!req.file) {
      res.status(400).json({ error: 'No file uploaded.' });
      return;
    }
    const folder = req.auth!.coupleId || `user_${req.auth!.userId}`;
    const safeUrl = `/api/media/${encodeURIComponent(folder)}/${encodeURIComponent(req.file.filename)}`;

    let attachmentId: string | null = null;
    if ((req.body?.encrypted === 'true' || req.body?.attachToChat === 'true') && req.auth!.coupleId) {
      attachmentId = crypto.randomUUID();
      await db.insert(messageAttachments).values({
        id: attachmentId,
        couple_id: req.auth!.coupleId,
        uploader_id: req.auth!.userId,
        file_path: safeUrl,
        mime_type: String(req.body.originalMime || req.file.mimetype),
        original_name: String(req.body.originalName || req.file.originalname).slice(0, 140),
        encrypted_iv: req.body?.encrypted === 'true' ? String(req.body.encryptedIv || '') : '',
        byte_size: req.file.size,
        created_at: new Date().toISOString(),
      });
    }

    res.status(201).json({
      url: safeUrl,
      attachmentId,
      mimeType: req.file.mimetype,
      size: req.file.size,
    });
  } catch (err) {
    sendError(res, 500, 'File upload failed.', err);
  }
});

app.get('/api/media/:folder/:filename', requireAuth, (req: AuthedRequest, res) => {
  const folder = String(req.params.folder || '');
  const filename = path.basename(String(req.params.filename || ''));

  const allowedUserFolder = `user_${req.auth!.userId}`;
  const allowedCoupleFolder = req.auth!.coupleId || '';
  if (folder !== allowedUserFolder && (!allowedCoupleFolder || folder !== allowedCoupleFolder)) {
    res.status(403).json({ error: 'Access denied to private media.' });
    return;
  }

  const baseDir = path.resolve(UPLOADS_ROOT, folder);
  const resolved = path.resolve(baseDir, filename);
  if (!resolved.startsWith(baseDir + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'Media not found.' });
    return;
  }
  res.setHeader('Cache-Control', 'private, max-age=300');
  res.sendFile(resolved);
});

// --- 5. Daily Bible Verse ---
app.get('/api/verse/today', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const today = getVerseForDate(new Date());
    const cacheKey = `couple:${coupleId}:verse:${today.dayKey}`;
    const cached = everUsCache.get<{ today: any; saved: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const saved = await db
      .select()
      .from(savedVerses)
      .where(eq(savedVerses.couple_id, coupleId))
      .orderBy(desc(savedVerses.created_at));
    const payload = { today, saved };
    everUsCache.set(cacheKey, payload, 20000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not load daily verse.', err);
  }
});

app.post('/api/verse/save', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { reference, text, note, shareWithPartner } = req.body || {};
    if (typeof reference !== 'string' || typeof text !== 'string') {
      res.status(400).json({ error: 'Verse reference and text are required.' });
      return;
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await db.insert(savedVerses).values({
      id,
      couple_id: req.auth!.coupleId!,
      user_id: req.auth!.userId,
      reference: reference.slice(0, 80),
      verse_text: text.slice(0, 600),
      note: String(note || '').slice(0, 240),
      created_at: now,
    });

    if (shareWithPartner) {
      const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      if (partnerId) {
        await createNotification(
          req.auth!.coupleId!,
          partnerId,
          'love',
          `${me?.display_name || 'Your partner'} shared today’s verse`,
          `${reference}: “${text.slice(0, 90)}…”`
        );
      }
    }
    const saved = await db
      .select()
      .from(savedVerses)
      .where(eq(savedVerses.couple_id, req.auth!.coupleId!))
      .orderBy(desc(savedVerses.created_at));
    broadcastToCouple(req.auth!.coupleId!, 'verse:updated', saved);
    res.status(201).json({ saved });
  } catch (err) {
    sendError(res, 500, 'Could not save verse.', err);
  }
});

// --- 6. Daily Tasks & Real-Time Sync ---
app.get('/api/tasks', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:tasks`;
    const cached = everUsCache.get<{ tasks: any[]; history: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }

    const taskList = await db
      .select()
      .from(tasks)
      .where(eq(tasks.couple_id, coupleId))
      .orderBy(asc(tasks.is_completed), desc(tasks.created_at));

    const history = await db
      .select({
        id: taskCompletions.id,
        task_id: taskCompletions.task_id,
        couple_id: taskCompletions.couple_id,
        completed_by: taskCompletions.completed_by,
        completed_at: taskCompletions.completed_at,
        note: taskCompletions.note,
        task_title: tasks.title,
        completer_name: users.display_name,
        completer_avatar: users.avatar_url,
      })
      .from(taskCompletions)
      .innerJoin(tasks, eq(tasks.id, taskCompletions.task_id))
      .innerJoin(users, eq(users.id, taskCompletions.completed_by))
      .where(eq(taskCompletions.couple_id, coupleId))
      .orderBy(desc(taskCompletions.completed_at))
      .limit(50);

    const payload = { tasks: taskList, history };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not fetch tasks.', err);
  }
});

app.post('/api/tasks', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { category, assigned_to, title, description, notes, due_at, reminder_at, recurrence } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Task title is required.' });
      return;
    }
    const validCat = ['partner_a', 'partner_b', 'shared'].includes(category) ? category : 'shared';
    const validRec = ['none', 'daily', 'weekly', 'monthly'].includes(recurrence) ? recurrence : 'none';
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    const [task] = await db
      .insert(tasks)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        category: validCat,
        assigned_to: assigned_to || null,
        title: title.trim().slice(0, 120),
        description: String(description || '').slice(0, 500),
        notes: String(notes || '').slice(0, 500),
        due_at: due_at || null,
        reminder_at: reminder_at || null,
        recurrence: validRec,
        created_by: req.auth!.userId,
        created_at: now,
        updated_at: now,
      })
      .returning();

    broadcastToCouple(req.auth!.coupleId!, 'task:sync', { action: 'create', task });
    res.status(201).json({ task });
  } catch (err) {
    sendError(res, 500, 'Could not create task.', err);
  }
});

app.patch('/api/tasks/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const taskId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(tasks)
      .where(and(eq(tasks.id, taskId), eq(tasks.couple_id, req.auth!.coupleId!)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Task not found.' });
      return;
    }

    const now = new Date().toISOString();
    const nextCompleted = typeof req.body?.is_completed === 'boolean' ? (req.body.is_completed ? 1 : 0) : existing.is_completed;
    const completedChangedToTrue = existing.is_completed === 0 && nextCompleted === 1;

    await db
      .update(tasks)
      .set({
        category: ['partner_a', 'partner_b', 'shared'].includes(req.body?.category) ? req.body.category : existing.category,
        title: typeof req.body?.title === 'string' && req.body.title.trim() ? req.body.title.trim().slice(0, 120) : existing.title,
        description: typeof req.body?.description === 'string' ? req.body.description.slice(0, 500) : existing.description,
        notes: typeof req.body?.notes === 'string' ? req.body.notes.slice(0, 500) : existing.notes,
        due_at: req.body?.due_at !== undefined ? req.body.due_at : existing.due_at,
        reminder_at: req.body?.reminder_at !== undefined ? req.body.reminder_at : existing.reminder_at,
        recurrence: ['none', 'daily', 'weekly', 'monthly'].includes(req.body?.recurrence) ? req.body.recurrence : existing.recurrence,
        is_completed: nextCompleted,
        completed_by: nextCompleted ? req.auth!.userId : null,
        completed_at: nextCompleted ? now : null,
        updated_at: now,
      })
      .where(and(eq(tasks.id, taskId), eq(tasks.couple_id, req.auth!.coupleId!)));

    if (completedChangedToTrue) {
      await db.insert(taskCompletions).values({
        id: crypto.randomUUID(),
        task_id: taskId,
        couple_id: req.auth!.coupleId!,
        completed_by: req.auth!.userId,
        completed_at: now,
        note: String(req.body?.completionNote || ''),
      });

      if (existing.recurrence && existing.recurrence !== 'none') {
        const baseDate = existing.due_at ? new Date(existing.due_at) : new Date();
        if (existing.recurrence === 'daily') baseDate.setDate(baseDate.getDate() + 1);
        if (existing.recurrence === 'weekly') baseDate.setDate(baseDate.getDate() + 7);
        if (existing.recurrence === 'monthly') baseDate.setMonth(baseDate.getMonth() + 1);
        await db.insert(tasks).values({
          id: crypto.randomUUID(),
          couple_id: req.auth!.coupleId!,
          category: existing.category,
          assigned_to: existing.assigned_to,
          title: existing.title,
          description: existing.description,
          notes: existing.notes,
          due_at: baseDate.toISOString().slice(0, 16),
          reminder_at: existing.reminder_at,
          recurrence: existing.recurrence,
          created_by: existing.created_by,
          created_at: now,
          updated_at: now,
        });
      }

      const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      if (partnerId && existing.category === 'shared') {
        await createNotification(
          req.auth!.coupleId!,
          partnerId,
          'tasks',
          'Shared Task Completed',
          `${me?.display_name || 'Your partner'} completed “${existing.title}”`
        );
      }
    }

    const updatedList = await db
      .select()
      .from(tasks)
      .where(eq(tasks.couple_id, req.auth!.coupleId!))
      .orderBy(asc(tasks.is_completed), desc(tasks.created_at));
    broadcastToCouple(req.auth!.coupleId!, 'task:sync', { action: 'refresh', tasks: updatedList });
    res.json({ tasks: updatedList });
  } catch (err) {
    sendError(res, 500, 'Could not update task.', err);
  }
});

app.delete('/api/tasks/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const deleted = await db
      .delete(tasks)
      .where(and(eq(tasks.id, String(req.params.id)), eq(tasks.couple_id, req.auth!.coupleId!)))
      .returning({ id: tasks.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Task not found.' });
      return;
    }
    broadcastToCouple(req.auth!.coupleId!, 'task:sync', { action: 'delete', id: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete task.', err);
  }
});

// --- 7. Protected Couple Chat (Readable by Both Partners + Replies + Emojis + Attachments + Audio) ---
function formatMessageWithDecryption(
  row: typeof encryptedMessages.$inferSelect,
  attachment: { file_path: string; mime_type: string; original_name: string; encrypted_iv: string } | null,
  coupleSecret: string
) {
  let decryptedText: string | undefined;
  let decryptedSticker: string | undefined;
  if (row.is_deleted === 1) {
    decryptedText = 'This message was deleted';
  } else if (row.iv.startsWith('srv:')) {
    const plain = decryptCouplePayload(coupleSecret, row.couple_id, row.ciphertext, row.iv);
    decryptedText = plain?.text;
    decryptedSticker = plain?.sticker;
  }

  return {
    ...row,
    attachment_url: attachment?.file_path || null,
    attachment_mime: attachment?.mime_type || null,
    attachment_name: attachment?.original_name || null,
    attachment_iv: attachment?.encrypted_iv || '',
    decryptedText,
    decryptedSticker,
  };
}

app.get('/api/chat/messages', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const coupleSecret = await ensureCoupleSecret(coupleId);
    const rows = await db
      .select({
        msg: encryptedMessages,
        attachment: {
          file_path: messageAttachments.file_path,
          mime_type: messageAttachments.mime_type,
          original_name: messageAttachments.original_name,
          encrypted_iv: messageAttachments.encrypted_iv,
        },
      })
      .from(encryptedMessages)
      .leftJoin(messageAttachments, eq(messageAttachments.id, encryptedMessages.attachment_id))
      .where(eq(encryptedMessages.couple_id, coupleId))
      .orderBy(asc(encryptedMessages.created_at));

    const formatted = rows.map((r) => formatMessageWithDecryption(r.msg, r.attachment?.file_path ? r.attachment : null, coupleSecret));
    res.json({ messages: formatted });
  } catch (err) {
    sendError(res, 500, 'Could not load chat messages.', err);
  }
});

app.post('/api/chat/messages', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const { text, sticker, ciphertext, iv, sender_pub_jwk, message_type, attachment_id, reply_to_id } = req.body || {};

    const partnerId = await getPartnerId(coupleId, req.auth!.userId);
    if (!partnerId) {
      res.status(400).json({ error: 'Waiting for your partner to join before sending messages.' });
      return;
    }

    const coupleSecret = await ensureCoupleSecret(coupleId);
    let finalCipher = '';
    let finalIv = '';

    if (typeof text === 'string' || typeof sticker === 'string') {
      const encrypted = encryptCouplePayload(coupleSecret, coupleId, {
        text: typeof text === 'string' ? text.slice(0, 4000) : undefined,
        sticker: typeof sticker === 'string' ? sticker.slice(0, 16) : undefined,
      });
      finalCipher = encrypted.ciphertext;
      finalIv = encrypted.iv;
    } else if (typeof ciphertext === 'string' && typeof iv === 'string' && ciphertext && iv) {
      finalCipher = ciphertext;
      finalIv = iv;
    } else {
      res.status(400).json({ error: 'Message content is required.' });
      return;
    }

    if (attachment_id) {
      const [attRow] = await db
        .select({ id: messageAttachments.id })
        .from(messageAttachments)
        .where(and(eq(messageAttachments.id, String(attachment_id)), eq(messageAttachments.couple_id, coupleId)))
        .limit(1);
      if (!attRow) {
        res.status(403).json({ error: 'Attachment does not belong to your couple space.' });
        return;
      }
    }

    if (reply_to_id) {
      const [replyRow] = await db
        .select({ id: encryptedMessages.id })
        .from(encryptedMessages)
        .where(and(eq(encryptedMessages.id, String(reply_to_id)), eq(encryptedMessages.couple_id, coupleId)))
        .limit(1);
      if (!replyRow) {
        res.status(404).json({ error: 'Replied-to message not found in your couple space.' });
        return;
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const [inserted] = await db
      .insert(encryptedMessages)
      .values({
        id,
        couple_id: coupleId,
        sender_id: req.auth!.userId,
        recipient_id: partnerId,
        ciphertext: finalCipher,
        iv: finalIv,
        sender_pub_jwk: sender_pub_jwk ? JSON.stringify(sender_pub_jwk) : '',
        message_type: typeof message_type === 'string' ? message_type : 'text',
        attachment_id: attachment_id ? String(attachment_id) : null,
        reply_to_id: reply_to_id ? String(reply_to_id) : null,
        delivered_at: now,
        created_at: now,
      })
      .returning();

    let attachment: { file_path: string; mime_type: string; original_name: string; encrypted_iv: string } | null = null;
    if (inserted.attachment_id) {
      const [att] = await db
        .select({
          file_path: messageAttachments.file_path,
          mime_type: messageAttachments.mime_type,
          original_name: messageAttachments.original_name,
          encrypted_iv: messageAttachments.encrypted_iv,
        })
        .from(messageAttachments)
        .where(eq(messageAttachments.id, inserted.attachment_id))
        .limit(1);
      attachment = att || null;
    }

    const formatted = formatMessageWithDecryption(inserted, attachment, coupleSecret);
    const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);

    await createNotification(
      coupleId,
      partnerId,
      'messages',
      `New message from ${me?.display_name || 'Your partner'}`,
      formatted.decryptedSticker
        ? `Sent ${formatted.decryptedSticker}`
        : formatted.decryptedText
          ? formatted.decryptedText.slice(0, 90)
          : 'Sent a private media attachment in Our Chat.'
    );
    broadcastToCouple(coupleId, 'chat:message', formatted);
    res.status(201).json({ message: formatted });
  } catch (err) {
    sendError(res, 500, 'Could not send message.', err);
  }
});

app.patch('/api/chat/messages/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const msgId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(encryptedMessages)
      .where(and(eq(encryptedMessages.id, msgId), eq(encryptedMessages.couple_id, coupleId)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Message not found.' });
      return;
    }

    if (req.body?.markRead && existing.recipient_id === req.auth!.userId && !existing.read_at) {
      const readAt = new Date().toISOString();
      await db.update(encryptedMessages).set({ read_at: readAt }).where(eq(encryptedMessages.id, msgId));
      broadcastToCouple(coupleId, 'chat:read', { id: msgId, read_at: readAt });
    }

    if (req.body?.reaction) {
      const reactions = JSON.parse(existing.reactions_json || '{}') as Record<string, string>;
      if (reactions[req.auth!.userId] === req.body.reaction) {
        delete reactions[req.auth!.userId];
      } else {
        reactions[req.auth!.userId] = String(req.body.reaction).slice(0, 8);
      }
      await db.update(encryptedMessages).set({ reactions_json: JSON.stringify(reactions) }).where(eq(encryptedMessages.id, msgId));
      broadcastToCouple(coupleId, 'chat:reaction', { id: msgId, reactions_json: JSON.stringify(reactions) });
    }

    if (typeof req.body?.text === 'string' && req.body.text.trim() && existing.sender_id === req.auth!.userId) {
      const coupleSecret = await ensureCoupleSecret(coupleId);
      const enc = encryptCouplePayload(coupleSecret, coupleId, { text: req.body.text.trim().slice(0, 4000) });
      await db
        .update(encryptedMessages)
        .set({ ciphertext: enc.ciphertext, iv: enc.iv, is_edited: 1 })
        .where(eq(encryptedMessages.id, msgId));
      broadcastToCouple(coupleId, 'chat:edit', { id: msgId });
    } else if (req.body?.ciphertext && req.body?.iv && existing.sender_id === req.auth!.userId) {
      await db
        .update(encryptedMessages)
        .set({ ciphertext: req.body.ciphertext, iv: req.body.iv, is_edited: 1 })
        .where(eq(encryptedMessages.id, msgId));
      broadcastToCouple(coupleId, 'chat:edit', { id: msgId });
    }

    if (req.body?.delete && existing.sender_id === req.auth!.userId) {
      await db.update(encryptedMessages).set({ is_deleted: 1 }).where(eq(encryptedMessages.id, msgId));
      broadcastToCouple(coupleId, 'chat:delete', { id: msgId });
    }

    const [updated] = await db.select().from(encryptedMessages).where(eq(encryptedMessages.id, msgId)).limit(1);
    const coupleSecret = await ensureCoupleSecret(coupleId);
    res.json({ message: formatMessageWithDecryption(updated, null, coupleSecret) });
  } catch (err) {
    sendError(res, 500, 'Could not update message.', err);
  }
});

// --- 8. Send Love Interactions ---
app.get('/api/love', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const items = await db
      .select()
      .from(loveInteractions)
      .where(eq(loveInteractions.couple_id, req.auth!.coupleId!))
      .orderBy(desc(loveInteractions.created_at))
      .limit(40);
    res.json({ items });
  } catch (err) {
    sendError(res, 500, 'Could not load love notes.', err);
  }
});

app.post('/api/love', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { kind, message } = req.body || {};
    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (!partnerId) {
      res.status(400).json({ error: 'Invite your partner first to send love.' });
      return;
    }
    const validKind = ['heart', 'kiss', 'hug', 'note'].includes(kind) ? kind : 'heart';
    const cleanMsg = typeof message === 'string' && message.trim() ? message.trim().slice(0, 200) : 'Thinking of you!';
    const id = crypto.randomUUID();
    const now = new Date().toISOString();

    const [item] = await db
      .insert(loveInteractions)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        sender_id: req.auth!.userId,
        recipient_id: partnerId,
        kind: validKind,
        message: cleanMsg,
        created_at: now,
      })
      .returning();

    const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
    await createNotification(req.auth!.coupleId!, partnerId, 'love', `${me?.display_name || 'Your partner'} sent you love`, cleanMsg, {
      loveId: id,
      kind: validKind,
    });
    broadcastToCouple(req.auth!.coupleId!, 'love:received', item);
    res.status(201).json({ item });
  } catch (err) {
    sendError(res, 500, 'Could not send love.', err);
  }
});

app.post('/api/love/:id/respond', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { emoji } = req.body || {};
    const now = new Date().toISOString();
    const [item] = await db
      .update(loveInteractions)
      .set({ response_emoji: String(emoji || '❤️').slice(0, 8), responded_at: now })
      .where(and(eq(loveInteractions.id, String(req.params.id)), eq(loveInteractions.couple_id, req.auth!.coupleId!)))
      .returning();
    broadcastToCouple(req.auth!.coupleId!, 'love:responded', item);
    res.json({ item });
  } catch (err) {
    sendError(res, 500, 'Could not respond to love.', err);
  }
});

// --- 9. Location Sharing ---
app.get('/api/location', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const prefs = await db.select().from(locationPreferences).where(eq(locationPreferences.couple_id, req.auth!.coupleId!));
    const updates = await db.select().from(locationUpdates).where(eq(locationUpdates.couple_id, req.auth!.coupleId!));
    const places = await db
      .select()
      .from(savedPlaces)
      .where(eq(savedPlaces.couple_id, req.auth!.coupleId!))
      .orderBy(desc(savedPlaces.created_at));

    const visibleUpdates = updates.filter((u) => {
      if (u.user_id === req.auth!.userId) return true;
      const p = prefs.find((x) => x.user_id === u.user_id);
      return Boolean(p && p.is_sharing === 1 && p.is_paused === 0);
    });

    res.json({ preferences: prefs, locations: visibleUpdates, savedPlaces: places });
  } catch (err) {
    sendError(res, 500, 'Could not fetch locations.', err);
  }
});

app.patch('/api/location/preferences', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const now = new Date().toISOString();
    const [current] = await db.select().from(locationPreferences).where(eq(locationPreferences.user_id, req.auth!.userId)).limit(1);
    const isSharing = typeof req.body?.is_sharing === 'boolean' ? (req.body.is_sharing ? 1 : 0) : Number(current?.is_sharing || 0);
    const isPaused = typeof req.body?.is_paused === 'boolean' ? (req.body.is_paused ? 1 : 0) : Number(current?.is_paused || 0);
    const alerts =
      typeof req.body?.arrival_alerts_enabled === 'boolean'
        ? req.body.arrival_alerts_enabled
          ? 1
          : 0
        : Number(current?.arrival_alerts_enabled ?? 1);

    await db
      .insert(locationPreferences)
      .values({
        user_id: req.auth!.userId,
        couple_id: req.auth!.coupleId!,
        is_sharing: isSharing,
        is_paused: isPaused,
        arrival_alerts_enabled: alerts,
        updated_at: now,
      })
      .onConflictDoUpdate({
        target: locationPreferences.user_id,
        set: { is_sharing: isSharing, is_paused: isPaused, arrival_alerts_enabled: alerts, updated_at: now },
      });

    broadcastToCouple(req.auth!.coupleId!, 'location:updated', { userId: req.auth!.userId });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not update location settings.', err);
  }
});

app.post('/api/location/update', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { latitude, longitude, accuracy, label } = req.body || {};
    if (typeof latitude !== 'number' || typeof longitude !== 'number') {
      res.status(400).json({ error: 'Valid coordinates required.' });
      return;
    }
    const [pref] = await db.select().from(locationPreferences).where(eq(locationPreferences.user_id, req.auth!.userId)).limit(1);
    if (!pref || pref.is_sharing !== 1 || pref.is_paused === 1) {
      res.status(403).json({ error: 'Location sharing is currently disabled or paused for your account.' });
      return;
    }
    const now = new Date().toISOString();
    await db
      .insert(locationUpdates)
      .values({
        user_id: req.auth!.userId,
        couple_id: req.auth!.coupleId!,
        latitude,
        longitude,
        accuracy: Number(accuracy || 0),
        label: String(label || '').slice(0, 80),
        updated_at: now,
      })
      .onConflictDoUpdate({
        target: locationUpdates.user_id,
        set: {
          latitude,
          longitude,
          accuracy: Number(accuracy || 0),
          label: String(label || '').slice(0, 80),
          updated_at: now,
        },
      });

    const places = await db
      .select()
      .from(savedPlaces)
      .where(and(eq(savedPlaces.couple_id, req.auth!.coupleId!), eq(savedPlaces.notify_on_arrival, 1)));
    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      for (const place of places) {
        const dist = haversineMeters(latitude, longitude, place.latitude, place.longitude);
        if (dist <= place.radius_meters) {
          await createNotification(
            req.auth!.coupleId!,
            partnerId,
            'location',
            `Arrival at ${place.name}`,
            `${me?.display_name || 'Your partner'} arrived near ${place.name}.`
          );
        }
      }
    }

    broadcastToCouple(req.auth!.coupleId!, 'location:updated', { userId: req.auth!.userId });
    res.json({ ok: true, updated_at: now });
  } catch (err) {
    sendError(res, 500, 'Could not update location.', err);
  }
});

app.post('/api/location/places', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { name, latitude, longitude, radius_meters, notify_on_arrival } = req.body || {};
    if (typeof name !== 'string' || !name.trim() || typeof latitude !== 'number' || typeof longitude !== 'number') {
      res.status(400).json({ error: 'Place name and coordinates are required.' });
      return;
    }
    const id = crypto.randomUUID();
    await db.insert(savedPlaces).values({
      id,
      couple_id: req.auth!.coupleId!,
      name: name.trim().slice(0, 60),
      latitude,
      longitude,
      radius_meters: Number(radius_meters || 200),
      notify_on_arrival: notify_on_arrival === false ? 0 : 1,
      created_by: req.auth!.userId,
      created_at: new Date().toISOString(),
    });
    broadcastToCouple(req.auth!.coupleId!, 'location:updated', { placeAdded: id });
    res.status(201).json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not save place.', err);
  }
});

app.delete('/api/location/places/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const deleted = await db
      .delete(savedPlaces)
      .where(and(eq(savedPlaces.id, String(req.params.id)), eq(savedPlaces.couple_id, req.auth!.coupleId!)))
      .returning({ id: savedPlaces.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Saved place not found.' });
      return;
    }
    broadcastToCouple(req.auth!.coupleId!, 'location:updated', { placeRemoved: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not remove place.', err);
  }
});

// --- 10. Server-Authoritative Couples Games ---
const TICTACTOE_WINS = [
  [0, 1, 2],
  [3, 4, 5],
  [6, 7, 8],
  [0, 3, 6],
  [1, 4, 7],
  [2, 5, 8],
  [0, 4, 8],
  [2, 4, 6],
];

app.get('/api/games', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const rows = await db
      .select()
      .from(gameSessions)
      .where(eq(gameSessions.couple_id, req.auth!.coupleId!))
      .orderBy(desc(gameSessions.updated_at));
    res.json({ sessions: rows.map((r) => maskGameSessionForUser(r, req.auth!.userId)) });
  } catch (err) {
    sendError(res, 500, 'Could not fetch games.', err);
  }
});

app.post('/api/games', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { game_type, state } = req.body || {};
    if (typeof game_type !== 'string') {
      res.status(400).json({ error: 'Game type is required.' });
      return;
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const coupleId = req.auth!.coupleId!;
    const userId = req.auth!.userId;
    const partnerId = await getPartnerId(coupleId, userId);

    // Carry forward existing total scores for this game_type if any
    const [prevGame] = await db
      .select()
      .from(gameSessions)
      .where(and(eq(gameSessions.couple_id, coupleId), eq(gameSessions.game_type, game_type)))
      .orderBy(desc(gameSessions.updated_at))
      .limit(1);

    let initialState: Record<string, any> = typeof state === 'object' && state ? { ...state } : {};
    let turnUserId: string | null = userId;
    let initialStatus = 'active';
    const scoreA = prevGame?.score_a || 0;
    const scoreB = prevGame?.score_b || 0;

    if (game_type === 'tictactoe') {
      initialState = {
        board: Array(9).fill(null),
        xUserId: userId,
        oUserId: partnerId || null,
        waitingForPartner: false,
        winner: null,
        winnerUserId: null,
        playerAId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerAId || userId : userId,
        playerBId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerBId || partnerId : partnerId,
      };
      turnUserId = userId;
    } else if (game_type === 'guess_my_answer') {
      const secretAnswer = typeof initialState.secretAnswer === 'string' ? initialState.secretAnswer.trim().slice(0, 300) : '';
      initialState = {
        question: typeof initialState.question === 'string' && initialState.question.trim() ? initialState.question.trim().slice(0, 200) : "What's my favourite thing about you?",
        authorId: userId,
        secretAnswer,
        guess: '',
        guesserId: partnerId || null,
        revealed: false,
        verdict: null,
        playerAId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerAId || userId : userId,
        playerBId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerBId || partnerId : partnerId,
      };
      turnUserId = partnerId || userId;
    } else if (game_type === 'know_me_quiz') {
      const durationSec = Math.min(45, Math.max(10, Number(initialState.durationSec || 20)));
      const deadline = new Date(Date.now() + durationSec * 1000).toISOString();
      initialState = {
        question: String(initialState.question || 'What is my favourite comfort snack?').slice(0, 200),
        options: Array.isArray(initialState.options) ? initialState.options.slice(0, 4).map((o: unknown) => String(o).slice(0, 80)) : [],
        hostId: userId,
        trueAnswer: String(initialState.trueAnswer || '').slice(0, 80),
        guesserAnswer: null,
        guesserId: partnerId || null,
        durationSec,
        roundStartedAt: now,
        roundDeadline: deadline,
        revealed: false,
        pointsAwarded: 0,
        timedOut: false,
        playerAId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerAId || userId : userId,
        playerBId: prevGame ? JSON.parse(prevGame.state_json || '{}').playerBId || partnerId : partnerId,
      };
      turnUserId = partnerId || userId;
    } else if (game_type === 'memory_match') {
      // Build shuffled deck on server using couple photo URLs or romantic symbols
      const photoUrls = Array.isArray(initialState.photoUrls)
        ? initialState.photoUrls.filter((u: unknown) => typeof u === 'string' && u.length > 0).slice(0, 8)
        : [];
      const fallbackIcons = ['💖', '🌹', '💌', '🍓', '🌙', '🧸', '💍', '🥂'];
      const pairCount = 6;
      const deckItems: Array<{ pairId: string; kind: 'image' | 'emoji'; value: string }> = [];
      for (let i = 0; i < pairCount; i += 1) {
        if (i < photoUrls.length) {
          deckItems.push({ pairId: `p${i}`, kind: 'image', value: photoUrls[i] });
        } else {
          deckItems.push({ pairId: `p${i}`, kind: 'emoji', value: fallbackIcons[i % fallbackIcons.length] });
        }
      }
      const doubled = [...deckItems, ...deckItems].map((card, idx) => ({ ...card, uid: idx }));
      for (let i = doubled.length - 1; i > 0; i -= 1) {
        const j = crypto.randomInt(0, i + 1);
        [doubled[i], doubled[j]] = [doubled[j], doubled[i]];
      }
      initialState = {
        cards: doubled,
        flippedIndices: [],
        matchedPairIds: [],
        matchedBy: {},
        lastMismatch: null,
        usesCouplePhotos: photoUrls.length > 0,
        playerAId: userId,
        playerBId: partnerId || null,
      };
      turnUserId = userId;
    }

    const [session] = await db
      .insert(gameSessions)
      .values({
        id,
        couple_id: coupleId,
        game_type,
        state_json: JSON.stringify(initialState),
        turn_user_id: turnUserId,
        status: initialStatus,
        score_a: scoreA,
        score_b: scoreB,
        updated_at: now,
        created_at: now,
      })
      .returning();

    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, userId)).limit(1);
      await createNotification(
        coupleId,
        partnerId,
        'games',
        'Game Invitation!',
        `${me?.display_name || 'Your partner'} started ${game_type.replace(/_/g, ' ')} with you.`
      );
    }
    broadcastGameToCouple(coupleId, session);
    res.status(201).json({ session: maskGameSessionForUser(session, userId) });
  } catch (err) {
    sendError(res, 500, 'Could not start game.', err);
  }
});

app.patch('/api/games/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const userId = req.auth!.userId;
    const partnerId = await getPartnerId(coupleId, userId);
    const gameId = String(req.params.id);

    const [existing] = await db
      .select()
      .from(gameSessions)
      .where(and(eq(gameSessions.id, gameId), eq(gameSessions.couple_id, coupleId)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Game session not found.' });
      return;
    }

    const now = new Date().toISOString();
    let currentState = JSON.parse(existing.state_json || '{}') as Record<string, any>;
    let nextTurnUserId = existing.turn_user_id;
    let nextStatus = existing.status;
    let nextScoreA = existing.score_a;
    let nextScoreB = existing.score_b;

    if (existing.game_type === 'tictactoe' && typeof req.body?.cellIndex === 'number') {
      if (existing.status !== 'active') {
        res.status(409).json({ error: 'This round has already finished. Start a new board!' });
        return;
      }
      if (!partnerId) {
        if (currentState.waitingForPartner || (existing.turn_user_id && existing.turn_user_id !== userId)) {
          res.status(409).json({ error: 'Waiting for your partner to join & take their turn!' });
          return;
        }
      } else {
        if (!currentState.oUserId) {
          currentState.oUserId = currentState.xUserId === userId ? partnerId : userId;
        }
        if (currentState.waitingForPartner && existing.turn_user_id === null) {
          if (currentState.lastMoveBy === userId) {
            res.status(409).json({ error: "Hold on — wait for your partner's move before playing again!" });
            return;
          }
        } else if (existing.turn_user_id && existing.turn_user_id !== userId) {
          res.status(409).json({ error: "Hold on — wait for your partner's move before playing again!" });
          return;
        }
      }

      const idx = Math.floor(req.body.cellIndex);
      const board = Array.isArray(currentState.board) ? [...currentState.board] : Array(9).fill(null);
      if (idx < 0 || idx > 8 || board[idx] !== null) {
        res.status(400).json({ error: 'Choose an empty square.' });
        return;
      }

      const symbol = currentState.xUserId === userId ? '💖' : '💋';
      board[idx] = symbol;
      const won = TICTACTOE_WINS.some(([a, b, c]) => board[a] && board[a] === board[b] && board[a] === board[c]);
      const draw = !won && board.every(Boolean);

      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, userId)).limit(1);
      if (won) {
        nextStatus = 'finished';
        currentState.winner = me?.display_name || 'Winner';
        currentState.winnerUserId = userId;
        currentState.waitingForPartner = false;
        const playerAId = currentState.playerAId || currentState.xUserId;
        if (userId === playerAId) nextScoreA += 1;
        else nextScoreB += 1;
      } else if (draw) {
        nextStatus = 'finished';
        currentState.winner = 'Draw';
        currentState.waitingForPartner = false;
      } else {
        // Strictly hand turn to partner (use null + waitingForPartner flag so FK turn_user_id -> users.id never fails)
        nextTurnUserId = partnerId || null;
        currentState.waitingForPartner = !partnerId;
      }
      currentState.board = board;
      currentState.lastMoveBy = userId;
    } else if (existing.game_type === 'memory_match' && req.body?.action) {
      if (existing.status !== 'active') {
        res.status(409).json({ error: 'This Memory Match game is finished! Start a new deck.' });
        return;
      }
      if (partnerId && existing.turn_user_id && existing.turn_user_id !== userId) {
        res.status(409).json({ error: "Wait for your partner's turn!" });
        return;
      }
      const action = req.body.action;
      const cards = Array.isArray(currentState.cards) ? currentState.cards : [];
      const flipped: number[] = Array.isArray(currentState.flippedIndices) ? [...currentState.flippedIndices] : [];
      const matched: string[] = Array.isArray(currentState.matchedPairIds) ? [...currentState.matchedPairIds] : [];
      const matchedBy: Record<string, number> = { ...(currentState.matchedBy || {}) };

      if (action === 'flip' && typeof req.body.cardIndex === 'number') {
        const ci = Math.floor(req.body.cardIndex);
        if (ci < 0 || ci >= cards.length) {
          res.status(400).json({ error: 'Invalid card.' });
          return;
        }
        const card = cards[ci];
        if (matched.includes(card.pairId) || flipped.includes(ci) || flipped.length >= 2) {
          res.status(400).json({ error: 'Card cannot be flipped right now.' });
          return;
        }
        flipped.push(ci);
        currentState.lastMismatch = null;
        if (flipped.length === 2) {
          const c1 = cards[flipped[0]];
          const c2 = cards[flipped[1]];
          if (c1.pairId === c2.pairId) {
            matched.push(c1.pairId);
            matchedBy[userId] = (matchedBy[userId] || 0) + 1;
            const playerAId = currentState.playerAId || userId;
            if (userId === playerAId) nextScoreA += 1;
            else nextScoreB += 1;
            currentState.flippedIndices = [];
            currentState.matchedPairIds = matched;
            currentState.matchedBy = matchedBy;
            if (matched.length >= cards.length / 2) {
              nextStatus = 'finished';
            }
          } else {
            // Leave both flipped momentarily; client/partner sees them, or resolve mismatch
            currentState.flippedIndices = flipped;
            currentState.lastMismatch = { indices: flipped, by: userId, at: now };
          }
        } else {
          currentState.flippedIndices = flipped;
        }
      } else if (action === 'resolve_mismatch') {
        currentState.flippedIndices = [];
        currentState.lastMismatch = null;
        if (partnerId) nextTurnUserId = partnerId;
      }
    } else if (existing.game_type === 'guess_my_answer' && req.body?.action) {
      const action = req.body.action;
      if (action === 'submit_guess') {
        if (currentState.authorId === userId) {
          res.status(403).json({ error: 'Your partner should guess your answer!' });
          return;
        }
        const guess = typeof req.body.guess === 'string' ? req.body.guess.trim().slice(0, 300) : '';
        if (!guess) {
          res.status(400).json({ error: 'Write your guess first!' });
          return;
        }
        currentState.guess = guess;
        currentState.guesserId = userId;
        currentState.revealed = true;
        nextTurnUserId = currentState.authorId;
        // Auto-bonus if exact or close text match
        const normSecret = String(currentState.secretAnswer || '').trim().toLowerCase();
        const normGuess = guess.toLowerCase();
        if (normSecret && (normSecret === normGuess || normSecret.includes(normGuess) || normGuess.includes(normSecret))) {
          currentState.verdict = 'spot_on';
          const playerAId = currentState.playerAId || currentState.authorId;
          if (userId === playerAId) nextScoreA += 10;
          else nextScoreB += 10;
          nextStatus = 'finished';
        }
      } else if (action === 'award_verdict' && currentState.authorId === userId && currentState.revealed) {
        const verdict = req.body.verdict === 'spot_on' ? 'spot_on' : req.body.verdict === 'close' ? 'close' : 'missed';
        if (!currentState.verdict) {
          const pts = verdict === 'spot_on' ? 10 : verdict === 'close' ? 5 : 0;
          const guesserId = currentState.guesserId || partnerId;
          const playerAId = currentState.playerAId || currentState.authorId;
          if (guesserId && pts > 0) {
            if (guesserId === playerAId) nextScoreA += pts;
            else nextScoreB += pts;
          }
        }
        currentState.verdict = verdict;
        nextStatus = 'finished';
      }
    } else if (existing.game_type === 'know_me_quiz' && req.body?.action) {
      const action = req.body.action;
      if (action === 'submit_answer') {
        if (currentState.hostId === userId) {
          res.status(403).json({ error: 'Your partner answers this question!' });
          return;
        }
        if (currentState.revealed) {
          res.status(409).json({ error: 'This timed question has already ended.' });
          return;
        }
        const selected = typeof req.body.answer === 'string' ? req.body.answer : '';
        const deadlineMs = currentState.roundDeadline ? new Date(currentState.roundDeadline).getTime() + 2500 : Date.now() + 1000;
        const inTime = Date.now() <= deadlineMs;
        const isCorrect = inTime && selected === currentState.trueAnswer;
        const pts = isCorrect ? 10 : 0;
        const playerAId = currentState.playerAId || currentState.hostId;
        if (pts > 0) {
          if (userId === playerAId) nextScoreA += pts;
          else nextScoreB += pts;
        }
        currentState.guesserId = userId;
        currentState.guesserAnswer = selected;
        currentState.revealed = true;
        currentState.pointsAwarded = pts;
        currentState.timedOut = !inTime;
        nextStatus = 'finished';
      } else if (action === 'timeout' && !currentState.revealed) {
        currentState.revealed = true;
        currentState.timedOut = true;
        currentState.pointsAwarded = 0;
        nextStatus = 'finished';
      }
    } else {
      // Other casual games (would_you_rather, couple_questions, quiz, drawing_guess, challenges)
      if (req.body?.state !== undefined && typeof req.body.state === 'object' && req.body.state !== null) {
        currentState = req.body.state;
      }
      if (req.body?.turn_user_id !== undefined) {
        const candidateTurn = req.body.turn_user_id;
        if (candidateTurn !== null && candidateTurn !== userId && candidateTurn !== partnerId) {
          res.status(400).json({ error: 'Invalid turn_user_id: must be a member of your couple space.' });
          return;
        }
        nextTurnUserId = candidateTurn;
      }
      if (req.body?.status) {
        if (!['active', 'finished'].includes(req.body.status)) {
          res.status(400).json({ error: 'Invalid game status.' });
          return;
        }
        nextStatus = req.body.status;
      }
      if (typeof req.body?.score_a === 'number' && Number.isFinite(req.body.score_a)) nextScoreA = Math.max(0, Math.floor(req.body.score_a));
      if (typeof req.body?.score_b === 'number' && Number.isFinite(req.body.score_b)) nextScoreB = Math.max(0, Math.floor(req.body.score_b));
    }

    const [updated] = await db
      .update(gameSessions)
      .set({
        state_json: JSON.stringify(currentState),
        turn_user_id: nextTurnUserId,
        status: nextStatus,
        score_a: nextScoreA,
        score_b: nextScoreB,
        updated_at: now,
      })
      .where(and(eq(gameSessions.id, gameId), eq(gameSessions.couple_id, coupleId)))
      .returning();

    broadcastGameToCouple(coupleId, updated);
    res.json({ session: maskGameSessionForUser(updated, userId) });
  } catch (err) {
    sendError(res, 500, 'Could not update game.', err);
  }
});

// --- 11. Our Plans ---
app.get('/api/plans', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:plans`;
    const cached = everUsCache.get<{ plans: any[]; updates: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const planList = await db.select().from(plans).where(eq(plans.couple_id, coupleId)).orderBy(desc(plans.updated_at));
    const updates = await db
      .select()
      .from(planUpdates)
      .where(eq(planUpdates.couple_id, coupleId))
      .orderBy(desc(planUpdates.created_at));
    const payload = { plans: planList, updates };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not fetch plans.', err);
  }
});

app.post('/api/plans', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { category, title, description, target_date, budget, assigned_to, checklist, notes } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Plan title is required.' });
      return;
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const items = Array.isArray(checklist) ? checklist : [];
    const doneCount = items.filter((i: { done?: boolean }) => i.done).length;
    const progress = items.length ? Math.round((doneCount / items.length) * 100) : 0;

    const [plan] = await db
      .insert(plans)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        category: String(category || 'Relationship goals'),
        title: title.trim().slice(0, 120),
        description: String(description || '').slice(0, 800),
        target_date: String(target_date || ''),
        budget: Number(budget || 0),
        assigned_to: assigned_to || null,
        checklist_json: JSON.stringify(items),
        progress,
        notes: String(notes || '').slice(0, 600),
        status: 'planned',
        created_by: req.auth!.userId,
        updated_at: now,
      })
      .returning();

    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(req.auth!.coupleId!, partnerId, 'plans', 'New Shared Plan', `${me?.display_name || 'Your partner'} added “${title.trim()}”.`);
    }
    broadcastToCouple(req.auth!.coupleId!, 'plan:updated', { id });
    res.status(201).json({ plan });
  } catch (err) {
    sendError(res, 500, 'Could not create plan.', err);
  }
});

app.patch('/api/plans/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const planId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(plans)
      .where(and(eq(plans.id, planId), eq(plans.couple_id, req.auth!.coupleId!)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Plan not found.' });
      return;
    }
    const checklist = Array.isArray(req.body?.checklist) ? req.body.checklist : JSON.parse(existing.checklist_json || '[]');
    const doneCount = checklist.filter((i: { done?: boolean }) => i.done).length;
    const computedProgress = checklist.length
      ? Math.round((doneCount / checklist.length) * 100)
      : typeof req.body?.progress === 'number'
        ? req.body.progress
        : existing.progress;

    const nextStatus = req.body?.status || (computedProgress === 100 ? 'completed' : existing.status);
    const now = new Date().toISOString();

    const [plan] = await db
      .update(plans)
      .set({
        category: req.body?.category || existing.category,
        title: typeof req.body?.title === 'string' && req.body.title.trim() ? req.body.title.trim() : existing.title,
        description: typeof req.body?.description === 'string' ? req.body.description : existing.description,
        target_date: req.body?.target_date !== undefined ? req.body.target_date : existing.target_date,
        budget: typeof req.body?.budget === 'number' ? req.body.budget : existing.budget,
        assigned_to: req.body?.assigned_to !== undefined ? req.body.assigned_to : existing.assigned_to,
        checklist_json: JSON.stringify(checklist),
        progress: computedProgress,
        notes: typeof req.body?.notes === 'string' ? req.body.notes : existing.notes,
        status: nextStatus,
        updated_at: now,
      })
      .where(and(eq(plans.id, planId), eq(plans.couple_id, req.auth!.coupleId!)))
      .returning();

    if (typeof req.body?.updateNote === 'string' && req.body.updateNote.trim()) {
      await db.insert(planUpdates).values({
        id: crypto.randomUUID(),
        plan_id: planId,
        couple_id: req.auth!.coupleId!,
        user_id: req.auth!.userId,
        content: req.body.updateNote.trim().slice(0, 400),
        created_at: now,
      });
    }

    broadcastToCouple(req.auth!.coupleId!, 'plan:updated', { id: planId });
    res.json({ plan });
  } catch (err) {
    sendError(res, 500, 'Could not update plan.', err);
  }
});

app.delete('/api/plans/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const deleted = await db
      .delete(plans)
      .where(and(eq(plans.id, String(req.params.id)), eq(plans.couple_id, req.auth!.coupleId!)))
      .returning({ id: plans.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Plan not found.' });
      return;
    }
    broadcastToCouple(req.auth!.coupleId!, 'plan:updated', { deleted: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete plan.', err);
  }
});

// --- 12. Our Memories ---
app.get('/api/memories', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:memories`;
    const cached = everUsCache.get<{ albums: any[]; memories: any[]; comments: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const albums = await db
      .select()
      .from(memoryAlbums)
      .where(eq(memoryAlbums.couple_id, coupleId))
      .orderBy(desc(memoryAlbums.created_at));
    const memList = await db
      .select()
      .from(memories)
      .where(eq(memories.couple_id, coupleId))
      .orderBy(desc(memories.memory_date), desc(memories.created_at));
    const comments = await db
      .select()
      .from(memoryComments)
      .where(eq(memoryComments.couple_id, coupleId))
      .orderBy(asc(memoryComments.created_at));
    const payload = { albums, memories: memList, comments };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not fetch memories.', err);
  }
});

app.post('/api/memories/albums', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { title } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Album title required.' });
      return;
    }
    const id = crypto.randomUUID();
    const [album] = await db
      .insert(memoryAlbums)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        title: title.trim().slice(0, 80),
        created_by: req.auth!.userId,
        created_at: new Date().toISOString(),
      })
      .returning();
    broadcastToCouple(req.auth!.coupleId!, 'memory:updated', { albumId: id });
    res.status(201).json({ album });
  } catch (err) {
    sendError(res, 500, 'Could not create album.', err);
  }
});

app.post('/api/memories', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { album_id, media_url, media_type, caption, memory_date, location_label } = req.body || {};
    const safeMediaUrl = sanitizeSafeMediaPath(media_url);
    if (!safeMediaUrl) {
      res.status(400).json({ error: 'A valid uploaded media URL is required.' });
      return;
    }
    const coupleId = req.auth!.coupleId!;
    if (album_id) {
      const [albumRow] = await db
        .select({ id: memoryAlbums.id })
        .from(memoryAlbums)
        .where(and(eq(memoryAlbums.id, String(album_id)), eq(memoryAlbums.couple_id, coupleId)))
        .limit(1);
      if (!albumRow) {
        res.status(404).json({ error: 'Album not found in your couple space.' });
        return;
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const [memory] = await db
      .insert(memories)
      .values({
        id,
        couple_id: coupleId,
        album_id: album_id ? String(album_id) : null,
        uploader_id: req.auth!.userId,
        media_url: safeMediaUrl,
        media_type: media_type === 'video' ? 'video' : 'image',
        caption: String(caption || '').slice(0, 400),
        memory_date: String(memory_date || now.slice(0, 10)),
        location_label: String(location_label || '').slice(0, 100),
        is_favorite: 0,
        created_at: now,
      })
      .returning();

    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        req.auth!.coupleId!,
        partnerId,
        'memories',
        'New Memory Added',
        `${me?.display_name || 'Your partner'} added a new moment to Our Memories.`
      );
    }
    broadcastToCouple(req.auth!.coupleId!, 'memory:updated', { id });
    res.status(201).json({ memory });
  } catch (err) {
    sendError(res, 500, 'Could not save memory.', err);
  }
});

app.patch('/api/memories/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const memId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(memories)
      .where(and(eq(memories.id, memId), eq(memories.couple_id, req.auth!.coupleId!)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Memory not found.' });
      return;
    }
    const nextFav = typeof req.body?.is_favorite === 'boolean' ? (req.body.is_favorite ? 1 : 0) : existing.is_favorite;
    const [memory] = await db
      .update(memories)
      .set({
        is_favorite: nextFav,
        caption: typeof req.body?.caption === 'string' ? req.body.caption.slice(0, 400) : existing.caption,
      })
      .where(and(eq(memories.id, memId), eq(memories.couple_id, req.auth!.coupleId!)))
      .returning();

    broadcastToCouple(req.auth!.coupleId!, 'memory:updated', { id: memId });
    res.json({ memory });
  } catch (err) {
    sendError(res, 500, 'Could not update memory.', err);
  }
});

app.post('/api/memories/:id/comments', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { content } = req.body || {};
    if (typeof content !== 'string' || !content.trim()) {
      res.status(400).json({ error: 'Comment text required.' });
      return;
    }
    const memId = String(req.params.id);
    const coupleId = req.auth!.coupleId!;
    const [memRow] = await db
      .select({ id: memories.id })
      .from(memories)
      .where(and(eq(memories.id, memId), eq(memories.couple_id, coupleId)))
      .limit(1);
    if (!memRow) {
      res.status(404).json({ error: 'Memory not found in your couple space.' });
      return;
    }

    await db.insert(memoryComments).values({
      id: crypto.randomUUID(),
      memory_id: memId,
      couple_id: coupleId,
      user_id: req.auth!.userId,
      content: content.trim().slice(0, 300),
      created_at: new Date().toISOString(),
    });
    broadcastToCouple(coupleId, 'memory:updated', { memoryId: memId });
    res.status(201).json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not add comment.', err);
  }
});

app.delete('/api/memories/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const deleted = await db
      .delete(memories)
      .where(and(eq(memories.id, String(req.params.id)), eq(memories.couple_id, req.auth!.coupleId!)))
      .returning({ id: memories.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Memory not found.' });
      return;
    }
    broadcastToCouple(req.auth!.coupleId!, 'memory:updated', { deleted: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete memory.', err);
  }
});

// --- 13. Special Dates ---
app.get('/api/special-dates', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:dates`;
    const cached = everUsCache.get<{ dates: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const dates = await db
      .select()
      .from(specialDates)
      .where(eq(specialDates.couple_id, coupleId))
      .orderBy(asc(specialDates.date_value));
    const payload = { dates };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not load special dates.', err);
  }
});

app.post('/api/special-dates', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { title, date_value, category, recurring_yearly, reminder_days_before, notes } = req.body || {};
    if (typeof title !== 'string' || !title.trim() || typeof date_value !== 'string' || !date_value) {
      res.status(400).json({ error: 'Title and date are required.' });
      return;
    }
    const id = crypto.randomUUID();
    const [dateRow] = await db
      .insert(specialDates)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        title: title.trim().slice(0, 100),
        date_value,
        category: String(category || 'milestone'),
        recurring_yearly: recurring_yearly === false ? 0 : 1,
        reminder_days_before: Number(reminder_days_before ?? 3),
        notes: String(notes || '').slice(0, 300),
        created_by: req.auth!.userId,
        created_at: new Date().toISOString(),
      })
      .returning();

    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        req.auth!.coupleId!,
        partnerId,
        'dates',
        'New Special Date Added',
        `${me?.display_name || 'Your partner'} added “${title.trim()}” (${date_value}).`
      );
    }
    broadcastToCouple(req.auth!.coupleId!, 'date:updated', { id });
    res.status(201).json({ date: dateRow });
  } catch (err) {
    sendError(res, 500, 'Could not add special date.', err);
  }
});

app.delete('/api/special-dates/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const deleted = await db
      .delete(specialDates)
      .where(and(eq(specialDates.id, String(req.params.id)), eq(specialDates.couple_id, req.auth!.coupleId!)))
      .returning({ id: specialDates.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Special date not found.' });
      return;
    }
    broadcastToCouple(req.auth!.coupleId!, 'date:updated', { deleted: req.params.id });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete special date.', err);
  }
});

// --- 14. Our Screen — Shared Wallpaper Replacement & Mutual Approval ---
app.get('/api/wallpapers', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:wallpapers`;
    const cached = everUsCache.get<{ wallpapers: any[]; approvals: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const wpList = await db
      .select()
      .from(wallpapers)
      .where(eq(wallpapers.couple_id, coupleId))
      .orderBy(desc(wallpapers.created_at));

    const approvals = await db
      .select({
        wallpaper_id: wallpaperApprovals.wallpaper_id,
        user_id: wallpaperApprovals.user_id,
        approved: wallpaperApprovals.approved,
        responded_at: wallpaperApprovals.responded_at,
      })
      .from(wallpaperApprovals)
      .innerJoin(wallpapers, eq(wallpapers.id, wallpaperApprovals.wallpaper_id))
      .where(eq(wallpapers.couple_id, coupleId));

    const payload = { wallpapers: wpList, approvals };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not load wallpapers.', err);
  }
});

app.post('/api/wallpapers', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { title, background_url, template_id, config, applyImmediately } = req.body || {};
    const safeBackgroundUrl = sanitizeSafeWallpaperPath(background_url);
    if (!safeBackgroundUrl) {
      res.status(400).json({ error: 'A valid wallpaper background is required.' });
      return;
    }
    const coupleId = req.auth!.coupleId!;
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const partnerId = await getPartnerId(coupleId, req.auth!.userId);
    const shouldActivateNow = applyImmediately !== false || !partnerId;
    const initialStatus = shouldActivateNow ? 'approved' : 'proposed';

    await db.transaction(async (tx) => {
      if (shouldActivateNow) {
        await tx
          .update(wallpapers)
          .set({ status: 'archived' })
          .where(and(eq(wallpapers.couple_id, coupleId), eq(wallpapers.status, 'approved')));
      }

      await tx.insert(wallpapers).values({
        id,
        couple_id: coupleId,
        created_by: req.auth!.userId,
        title: String(title || 'Our Custom Screen').slice(0, 80),
        background_url: safeBackgroundUrl,
        template_id: String(template_id || 'romantic-clock'),
        config_json: JSON.stringify(config || {}),
        status: initialStatus,
        created_at: now,
      });

      await tx.insert(wallpaperApprovals).values({
        wallpaper_id: id,
        user_id: req.auth!.userId,
        approved: 1,
        responded_at: now,
      });

      if (shouldActivateNow) {
        await tx.update(couples).set({ active_wallpaper_id: id }).where(eq(couples.id, coupleId));
      }
    });

    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        coupleId,
        partnerId,
        'wallpapers',
        shouldActivateNow ? 'New Shared Wallpaper Applied' : 'New Wallpaper Approval Request',
        shouldActivateNow
          ? `${me?.display_name || 'Your partner'} updated the shared wallpaper across both of your EverUs screens.`
          : `${me?.display_name || 'Your partner'} designed “${String(title || 'Our Screen')}” for your approval.`
      );
    }

    const [created] = await db.select().from(wallpapers).where(eq(wallpapers.id, id)).limit(1);
    broadcastToCouple(coupleId, 'wallpaper:updated', { id, active: shouldActivateNow });
    if (shouldActivateNow) {
      broadcastToCouple(coupleId, 'couple:updated', { reason: 'wallpaper', active_wallpaper_id: id });
    }
    res.status(201).json({ wallpaper: created });
  } catch (err) {
    sendError(res, 500, 'Could not save wallpaper.', err);
  }
});

app.post('/api/wallpapers/:id/activate', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const wpId = String(req.params.id);
    const [wp] = await db
      .select()
      .from(wallpapers)
      .where(and(eq(wallpapers.id, wpId), eq(wallpapers.couple_id, coupleId)))
      .limit(1);

    if (!wp) {
      res.status(404).json({ error: 'Wallpaper not found.' });
      return;
    }

    await db.transaction(async (tx) => {
      await tx
        .update(wallpapers)
        .set({ status: 'archived' })
        .where(and(eq(wallpapers.couple_id, coupleId), eq(wallpapers.status, 'approved')));
      await tx.update(wallpapers).set({ status: 'approved' }).where(eq(wallpapers.id, wpId));
      await tx.update(couples).set({ active_wallpaper_id: wpId }).where(eq(couples.id, coupleId));
    });

    const partnerId = await getPartnerId(coupleId, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        coupleId,
        partnerId,
        'wallpapers',
        'Shared Wallpaper Updated',
        `${me?.display_name || 'Your partner'} set “${wp.title}” as the shared wallpaper for both screens.`
      );
    }

    broadcastToCouple(coupleId, 'wallpaper:updated', { id: wpId, active: true });
    broadcastToCouple(coupleId, 'couple:updated', { reason: 'wallpaper', active_wallpaper_id: wpId });
    res.json({ ok: true, active_wallpaper_id: wpId });
  } catch (err) {
    sendError(res, 500, 'Could not activate wallpaper.', err);
  }
});

app.post('/api/wallpapers/:id/respond', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { approved } = req.body || {};
    const coupleId = req.auth!.coupleId!;
    const wpId = String(req.params.id);
    const [wp] = await db
      .select()
      .from(wallpapers)
      .where(and(eq(wallpapers.id, wpId), eq(wallpapers.couple_id, coupleId)))
      .limit(1);

    if (!wp) {
      res.status(404).json({ error: 'Wallpaper not found.' });
      return;
    }

    const now = new Date().toISOString();
    await db.transaction(async (tx) => {
      await tx
        .insert(wallpaperApprovals)
        .values({
          wallpaper_id: wpId,
          user_id: req.auth!.userId,
          approved: approved ? 1 : 0,
          responded_at: now,
        })
        .onConflictDoUpdate({
          target: [wallpaperApprovals.wallpaper_id, wallpaperApprovals.user_id],
          set: { approved: approved ? 1 : 0, responded_at: now },
        });

      const approvalsList = await tx
        .select()
        .from(wallpaperApprovals)
        .where(and(eq(wallpaperApprovals.wallpaper_id, wpId), eq(wallpaperApprovals.approved, 1)));
      const members = await tx.select({ user_id: coupleMembers.user_id }).from(coupleMembers).where(eq(coupleMembers.couple_id, coupleId));

      if (!approved) {
        await tx.update(wallpapers).set({ status: 'archived' }).where(eq(wallpapers.id, wpId));
      } else if (approvalsList.length >= members.length) {
        await tx
          .update(wallpapers)
          .set({ status: 'archived' })
          .where(and(eq(wallpapers.couple_id, coupleId), eq(wallpapers.status, 'approved')));
        await tx.update(wallpapers).set({ status: 'approved' }).where(eq(wallpapers.id, wpId));
        await tx.update(couples).set({ active_wallpaper_id: wpId }).where(eq(couples.id, coupleId));
      }
    });

    broadcastToCouple(coupleId, 'wallpaper:updated', { id: wpId });
    broadcastToCouple(coupleId, 'couple:updated', { reason: 'wallpaper' });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not respond to wallpaper.', err);
  }
});

// --- 15. Our Growth (Goals & Habits) ---
app.get('/api/growth', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:growth`;
    const cached = everUsCache.get<{ goals: any[]; habits: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const goalList = await db
      .select()
      .from(goals)
      .where(eq(goals.couple_id, coupleId))
      .orderBy(asc(goals.is_completed), desc(goals.created_at));
    const habitList = await db
      .select()
      .from(habits)
      .where(eq(habits.couple_id, coupleId))
      .orderBy(desc(habits.created_at));
    const payload = { goals: goalList, habits: habitList };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not fetch growth data.', err);
  }
});

app.post('/api/growth/goals', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { scope, title, description, target_date } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Goal title required.' });
      return;
    }
    const id = crypto.randomUUID();
    const [goal] = await db
      .insert(goals)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        owner_id: req.auth!.userId,
        scope: scope === 'shared' ? 'shared' : 'personal',
        title: title.trim().slice(0, 120),
        description: String(description || '').slice(0, 400),
        target_date: String(target_date || ''),
        progress: 0,
        is_completed: 0,
        created_at: new Date().toISOString(),
      })
      .returning();
    broadcastToCouple(req.auth!.coupleId!, 'growth:updated', { goalId: id });
    res.status(201).json({ goal });
  } catch (err) {
    sendError(res, 500, 'Could not create goal.', err);
  }
});

app.patch('/api/growth/goals/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const goalId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(goals)
      .where(and(eq(goals.id, goalId), eq(goals.couple_id, req.auth!.coupleId!)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Goal not found.' });
      return;
    }

    const isPersonalNonOwner = existing.scope === 'personal' && existing.owner_id !== req.auth!.userId;
    if (isPersonalNonOwner && (req.body?.progress !== undefined || req.body?.is_completed !== undefined)) {
      res.status(403).json({ error: 'Only the goal owner can update personal goal progress (partners can leave encouragement notes).' });
      return;
    }

    const nextProgress =
      !isPersonalNonOwner && typeof req.body?.progress === 'number'
        ? Math.min(100, Math.max(0, req.body.progress))
        : existing.progress;
    const nextDone =
      !isPersonalNonOwner && typeof req.body?.is_completed === 'boolean'
        ? req.body.is_completed
          ? 1
          : 0
        : !isPersonalNonOwner && nextProgress === 100
          ? 1
          : existing.is_completed;
    const [goal] = await db
      .update(goals)
      .set({
        progress: nextProgress,
        is_completed: nextDone,
        encouragement_note: typeof req.body?.encouragement_note === 'string' ? req.body.encouragement_note.slice(0, 240) : existing.encouragement_note,
      })
      .where(and(eq(goals.id, goalId), eq(goals.couple_id, req.auth!.coupleId!)))
      .returning();

    broadcastToCouple(req.auth!.coupleId!, 'growth:updated', { goalId });
    res.json({ goal });
  } catch (err) {
    sendError(res, 500, 'Could not update goal.', err);
  }
});

app.post('/api/growth/habits', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { title, frequency } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Habit title required.' });
      return;
    }
    const id = crypto.randomUUID();
    const [habit] = await db
      .insert(habits)
      .values({
        id,
        couple_id: req.auth!.coupleId!,
        owner_id: req.auth!.userId,
        title: title.trim().slice(0, 100),
        frequency: ['daily', 'weekly'].includes(frequency) ? frequency : 'daily',
        streak: 0,
        history_json: '[]',
        created_at: new Date().toISOString(),
      })
      .returning();
    broadcastToCouple(req.auth!.coupleId!, 'growth:updated', { habitId: id });
    res.status(201).json({ habit });
  } catch (err) {
    sendError(res, 500, 'Could not create habit.', err);
  }
});

app.post('/api/growth/habits/:id/check', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const habitId = String(req.params.id);
    const [habit] = await db
      .select()
      .from(habits)
      .where(and(eq(habits.id, habitId), eq(habits.couple_id, req.auth!.coupleId!)))
      .limit(1);

    if (!habit) {
      res.status(404).json({ error: 'Habit not found.' });
      return;
    }
    if (habit.owner_id !== req.auth!.userId) {
      res.status(403).json({ error: 'Only the habit owner can check in on this habit.' });
      return;
    }
    const today = new Date().toISOString().slice(0, 10);
    const history = JSON.parse(habit.history_json || '[]') as string[];
    if (!history.includes(today)) {
      history.push(today);
      await db
        .update(habits)
        .set({
          streak: habit.streak + 1,
          last_completed_date: today,
          history_json: JSON.stringify(history.slice(-60)),
        })
        .where(eq(habits.id, habit.id));
    }
    const [updated] = await db.select().from(habits).where(eq(habits.id, habit.id)).limit(1);
    broadcastToCouple(req.auth!.coupleId!, 'growth:updated', { habitId: habit.id });
    res.json({ habit: updated });
  } catch (err) {
    sendError(res, 500, 'Could not check in habit.', err);
  }
});

// --- 16. Notifications Feed ---
app.get('/api/notifications', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const notifList = await db
      .select()
      .from(notifications)
      .where(and(eq(notifications.user_id, req.auth!.userId), eq(notifications.couple_id, req.auth!.coupleId!)))
      .orderBy(desc(notifications.created_at))
      .limit(40);
    res.json({ notifications: notifList });
  } catch (err) {
    sendError(res, 500, 'Could not load notifications.', err);
  }
});

app.post('/api/notifications/read-all', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    await db
      .update(notifications)
      .set({ is_read: 1 })
      .where(and(eq(notifications.user_id, req.auth!.userId), eq(notifications.couple_id, req.auth!.coupleId!)));
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not mark notifications read.', err);
  }
});

// --- 17. EverAsk — Spin For Us ---
const SPIN_CATEGORIES = ['Romantic', 'Adventure', 'Entertainment', 'Food', 'Connection', 'Spontaneous'] as const;

const STARTER_SPIN_ACTIVITIES: Array<{ title: string; category: (typeof SPIN_CATEGORIES)[number]; description: string }> = [
  { title: 'Random date', category: 'Romantic', description: 'Pick a spot neither of you has visited yet and dress up just because.' },
  { title: 'Movie night', category: 'Entertainment', description: 'Cozy blankets, snacks, and alternating picks with zero phones.' },
  { title: 'Lunch together', category: 'Food', description: 'Meet up or plate something warm at noon and actually sit down together.' },
  { title: 'Night walk', category: 'Adventure', description: 'Stargaze around your neighbourhood holding hands with warm drinks.' },
  { title: 'Cook together', category: 'Food', description: 'Split a brand-new recipe, put on music, and taste-test as you go.' },
  { title: 'Gaming together', category: 'Entertainment', description: 'Co-op campaign or friendly couch rivalry with loser making tea.' },
  { title: 'Deep conversations', category: 'Connection', description: 'Ask 5 heartfelt questions about dreams, memories, and next-year wishes.' },
  { title: 'Surprise date', category: 'Spontaneous', description: 'One partner gets 20 minutes to plan a mystery outing or mini-adventure.' },
  { title: 'Sunset picnic', category: 'Romantic', description: 'Pack fruit, pastries, and a throw blanket for golden hour.' },
  { title: 'Sunrise coffee run', category: 'Spontaneous', description: 'Sneak out early for iced lattes or croissants before the day starts.' },
  { title: 'Scenic drive', category: 'Adventure', description: 'Take a winding route with both of your favourite playlists queued.' },
  { title: 'Gratitude & prayer moment', category: 'Connection', description: 'Share three things you appreciate about each other from this week.' },
];

async function ensureStarterSpinActivities(coupleId: string, creatorUserId: string) {
  const [countRow] = await db
    .select({ c: sql<number>`cast(count(*) as int)` })
    .from(spinActivities)
    .where(eq(spinActivities.couple_id, coupleId));
  if ((countRow?.c || 0) > 0) return;

  const now = new Date().toISOString();
  await db.insert(spinActivities).values(
    STARTER_SPIN_ACTIVITIES.map((item) => ({
      id: crypto.randomUUID(),
      couple_id: coupleId,
      created_by: creatorUserId,
      title: item.title,
      category: item.category,
      description: item.description,
      is_custom: 0,
      is_unavailable: 0,
      last_completed_at: '',
      completion_count: 0,
      created_at: now,
    }))
  );
}

app.get('/api/spin', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:spin`;
    const cached = everUsCache.get<{ activities: any[]; history: any[]; activeSpin: any }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    await ensureStarterSpinActivities(coupleId, req.auth!.userId);
    const activities = await db
      .select()
      .from(spinActivities)
      .where(eq(spinActivities.couple_id, coupleId))
      .orderBy(asc(spinActivities.is_unavailable), desc(spinActivities.is_custom), asc(spinActivities.created_at));
    const history = await db
      .select()
      .from(spinHistory)
      .where(eq(spinHistory.couple_id, coupleId))
      .orderBy(desc(spinHistory.created_at))
      .limit(40);
    const activeSpin = history.find((h) => h.status === 'pending' || h.status === 'accepted') || null;
    const payload = { activities, history, activeSpin };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not load Spin for Us.', err);
  }
});

app.post('/api/spin/activities', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { title, category, description } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Activity title is required.' });
      return;
    }
    const validCat = SPIN_CATEGORIES.includes(category) ? category : 'Spontaneous';
    const [activity] = await db
      .insert(spinActivities)
      .values({
        id: crypto.randomUUID(),
        couple_id: req.auth!.coupleId!,
        created_by: req.auth!.userId,
        title: title.trim().slice(0, 80),
        category: validCat,
        description: String(description || '').trim().slice(0, 240),
        is_custom: 1,
        is_unavailable: 0,
        last_completed_at: '',
        completion_count: 0,
        created_at: new Date().toISOString(),
      })
      .returning();

    broadcastToCouple(req.auth!.coupleId!, 'spin:updated', { action: 'activity_added', id: activity.id });
    res.status(201).json({ activity });
  } catch (err) {
    sendError(res, 500, 'Could not add activity.', err);
  }
});

app.patch('/api/spin/activities/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const activityId = String(req.params.id);
    const coupleId = req.auth!.coupleId!;
    const [existing] = await db
      .select()
      .from(spinActivities)
      .where(and(eq(spinActivities.id, activityId), eq(spinActivities.couple_id, coupleId)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Activity not found.' });
      return;
    }

    const { title, category, description, is_unavailable } = req.body || {};
    const [updated] = await db
      .update(spinActivities)
      .set({
        title: typeof title === 'string' && title.trim() ? title.trim().slice(0, 80) : existing.title,
        category: SPIN_CATEGORIES.includes(category) ? category : existing.category,
        description: typeof description === 'string' ? description.trim().slice(0, 240) : existing.description,
        is_unavailable: typeof is_unavailable === 'boolean' ? (is_unavailable ? 1 : 0) : existing.is_unavailable,
      })
      .where(and(eq(spinActivities.id, activityId), eq(spinActivities.couple_id, coupleId)))
      .returning();

    broadcastToCouple(coupleId, 'spin:updated', { action: 'activity_updated', id: activityId });
    res.json({ activity: updated });
  } catch (err) {
    sendError(res, 500, 'Could not update activity.', err);
  }
});

app.delete('/api/spin/activities/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const activityId = String(req.params.id);
    const deleted = await db
      .delete(spinActivities)
      .where(and(eq(spinActivities.id, activityId), eq(spinActivities.couple_id, coupleId)))
      .returning({ id: spinActivities.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Activity not found.' });
      return;
    }
    broadcastToCouple(coupleId, 'spin:updated', { action: 'activity_deleted', id: activityId });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete activity.', err);
  }
});

app.post('/api/spin/roll', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    await ensureStarterSpinActivities(coupleId, req.auth!.userId);
    const requestedCat = typeof req.body?.category === 'string' ? req.body.category : 'All';

    const allActivities = await db
      .select()
      .from(spinActivities)
      .where(eq(spinActivities.couple_id, coupleId));

    let eligiblePool = allActivities.filter((a) => a.is_unavailable === 0);
    if (requestedCat !== 'All' && SPIN_CATEGORIES.includes(requestedCat as any)) {
      eligiblePool = eligiblePool.filter((a) => a.category === requestedCat);
    }
    if (eligiblePool.length === 0) {
      res.status(400).json({ error: 'No available activities in this category yet. Unmark one or add a custom idea!' });
      return;
    }

    const recentHistory = await db
      .select()
      .from(spinHistory)
      .where(eq(spinHistory.couple_id, coupleId))
      .orderBy(desc(spinHistory.created_at))
      .limit(8);

    const lastSpunId = recentHistory[0]?.activity_id || null;
    const recentCompletedIds = new Set(
      recentHistory.filter((h) => h.status === 'completed' && h.activity_id).map((h) => h.activity_id as string)
    );
    const fourteenDaysMs = 14 * 24 * 60 * 60 * 1000;
    const nowMs = Date.now();

    let preferred = eligiblePool.filter((a) => {
      if (eligiblePool.length > 1 && a.id === lastSpunId) return false;
      if (recentCompletedIds.has(a.id)) return false;
      if (a.last_completed_at && nowMs - new Date(a.last_completed_at).getTime() < fourteenDaysMs) return false;
      return true;
    });

    if (preferred.length === 0) {
      preferred = eligiblePool.filter((a) => eligiblePool.length <= 1 || a.id !== lastSpunId);
    }
    if (preferred.length === 0) {
      preferred = eligiblePool;
    }

    const picked = preferred[crypto.randomInt(0, preferred.length)];
    const now = new Date().toISOString();

    await db
      .update(spinHistory)
      .set({ status: 'skipped', updated_at: now })
      .where(and(eq(spinHistory.couple_id, coupleId), eq(spinHistory.status, 'pending')));

    const [entry] = await db
      .insert(spinHistory)
      .values({
        id: crypto.randomUUID(),
        couple_id: coupleId,
        activity_id: picked.id,
        spun_by: req.auth!.userId,
        title: picked.title,
        category: picked.category,
        status: 'pending',
        acted_by: req.auth!.userId,
        created_at: now,
        updated_at: now,
      })
      .returning();

    const partnerId = await getPartnerId(coupleId, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        coupleId,
        partnerId,
        'spin',
        'Spin for Us Result!',
        `${me?.display_name || 'Your partner'} spun the wheel and landed on: “${picked.title}” (${picked.category}).`
      );
    }

    broadcastToCouple(coupleId, 'spin:updated', { action: 'rolled', historyEntry: entry, selectedActivity: picked });
    res.status(201).json({ selectedActivity: picked, historyEntry: entry });
  } catch (err) {
    sendError(res, 500, 'Could not spin the wheel.', err);
  }
});

app.patch('/api/spin/history/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const historyId = String(req.params.id);
    const { status } = req.body || {};
    const validStatuses = ['accepted', 'saved', 'completed', 'skipped', 'unavailable'];
    if (!validStatuses.includes(status)) {
      res.status(400).json({ error: 'Invalid spin status action.' });
      return;
    }

    const [existing] = await db
      .select()
      .from(spinHistory)
      .where(and(eq(spinHistory.id, historyId), eq(spinHistory.couple_id, coupleId)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Spin entry not found.' });
      return;
    }

    const now = new Date().toISOString();
    await db.transaction(async (tx) => {
      await tx
        .update(spinHistory)
        .set({ status, acted_by: req.auth!.userId, updated_at: now })
        .where(eq(spinHistory.id, historyId));

      if (existing.activity_id && status === 'completed') {
        const [act] = await tx.select().from(spinActivities).where(eq(spinActivities.id, existing.activity_id)).limit(1);
        if (act) {
          await tx
            .update(spinActivities)
            .set({ last_completed_at: now, completion_count: act.completion_count + 1 })
            .where(eq(spinActivities.id, act.id));
        }
      } else if (existing.activity_id && status === 'unavailable') {
        await tx.update(spinActivities).set({ is_unavailable: 1 }).where(eq(spinActivities.id, existing.activity_id));
      }
    });

    const [updated] = await db.select().from(spinHistory).where(eq(spinHistory.id, historyId)).limit(1);
    const partnerId = await getPartnerId(coupleId, req.auth!.userId);
    if (partnerId && (status === 'accepted' || status === 'completed')) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        coupleId,
        partnerId,
        'spin',
        status === 'accepted' ? 'Spin Activity Accepted!' : 'Spin Activity Completed!',
        `${me?.display_name || 'Your partner'} marked “${existing.title}” as ${status}.`
      );
    }

    broadcastToCouple(coupleId, 'spin:updated', { action: 'status', id: historyId, status });
    res.json({ historyEntry: updated });
  } catch (err) {
    sendError(res, 500, 'Could not update spin status.', err);
  }
});

// --- 18. EverAsk — Our Bucket List ---
const BUCKET_CATEGORIES = [
  'gifts',
  'foods_snacks',
  'clothing_accessories',
  'books_games_gadgets',
  'restaurants_places',
  'experiences_activities',
  'dreams_wishes',
] as const;

function sanitizeSafeHttpUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim().slice(0, 500);
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

function sanitizeSafeMediaPath(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim().slice(0, 500);
  if (!trimmed) return '';
  if ((trimmed.startsWith('/api/media/') || trimmed.startsWith('/src/assets/') || trimmed.startsWith('/assets/')) && !trimmed.includes('..')) {
    return trimmed;
  }
  return sanitizeSafeHttpUrl(trimmed);
}

function sanitizeSafeWallpaperPath(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim().slice(0, 600);
  if (!trimmed) return '';
  if (/^gradient:[a-z0-9_-]{2,40}$/i.test(trimmed)) return trimmed;
  return sanitizeSafeMediaPath(trimmed);
}

app.get('/api/bucket-list', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const cacheKey = `couple:${coupleId}:bucket`;
    const cached = everUsCache.get<{ items: any[] }>(cacheKey);
    if (cached) {
      res.json(cached);
      return;
    }
    const items = await db
      .select()
      .from(bucketListItems)
      .where(eq(bucketListItems.couple_id, coupleId))
      .orderBy(asc(bucketListItems.status), desc(bucketListItems.created_at));
    const payload = { items };
    everUsCache.set(cacheKey, payload, 15000);
    res.json(payload);
  } catch (err) {
    sendError(res, 500, 'Could not load bucket list.', err);
  }
});

app.post('/api/bucket-list', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const { category, title, notes, link_url, image_url, price_label, priority } = req.body || {};
    if (typeof title !== 'string' || !title.trim()) {
      res.status(400).json({ error: 'Bucket list item title is required.' });
      return;
    }
    const validCat = BUCKET_CATEGORIES.includes(category) ? category : 'dreams_wishes';
    const validPriority = ['low', 'medium', 'high'].includes(priority) ? priority : 'medium';
    const now = new Date().toISOString();

    const [item] = await db
      .insert(bucketListItems)
      .values({
        id: crypto.randomUUID(),
        couple_id: req.auth!.coupleId!,
        created_by: req.auth!.userId,
        category: validCat,
        title: title.trim().slice(0, 120),
        notes: String(notes || '').trim().slice(0, 500),
        link_url: sanitizeSafeHttpUrl(link_url),
        image_url: sanitizeSafeMediaPath(image_url),
        price_label: String(price_label || '').trim().slice(0, 40),
        priority: validPriority,
        status: 'wishlist',
        hearts_json: JSON.stringify([req.auth!.userId]),
        created_at: now,
        updated_at: now,
      })
      .returning();

    const partnerId = await getPartnerId(req.auth!.coupleId!, req.auth!.userId);
    if (partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, req.auth!.userId)).limit(1);
      await createNotification(
        req.auth!.coupleId!,
        partnerId,
        'bucket',
        'New Our Bucket List Wish',
        `${me?.display_name || 'Your partner'} added “${item.title}” to Our Bucket List.`
      );
    }

    broadcastToCouple(req.auth!.coupleId!, 'bucket:updated', { action: 'create', id: item.id });
    res.status(201).json({ item });
  } catch (err) {
    sendError(res, 500, 'Could not add bucket list item.', err);
  }
});

app.patch('/api/bucket-list/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const itemId = String(req.params.id);
    const [existing] = await db
      .select()
      .from(bucketListItems)
      .where(and(eq(bucketListItems.id, itemId), eq(bucketListItems.couple_id, coupleId)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Bucket list item not found.' });
      return;
    }

    const { category, title, notes, link_url, image_url, price_label, priority, status, toggleHeart, toggleClaim } = req.body || {};
    let hearts = JSON.parse(existing.hearts_json || '[]') as string[];
    if (toggleHeart) {
      if (hearts.includes(req.auth!.userId)) {
        hearts = hearts.filter((id) => id !== req.auth!.userId);
      } else {
        hearts.push(req.auth!.userId);
      }
    }

    let nextClaimed = existing.claimed_by;
    if (toggleClaim) {
      nextClaimed = existing.claimed_by === req.auth!.userId ? null : req.auth!.userId;
    }

    const nextStatus = ['wishlist', 'planned', 'completed'].includes(status) ? status : existing.status;
    const now = new Date().toISOString();

    const [updated] = await db
      .update(bucketListItems)
      .set({
        category: BUCKET_CATEGORIES.includes(category) ? category : existing.category,
        title: typeof title === 'string' && title.trim() ? title.trim().slice(0, 120) : existing.title,
        notes: typeof notes === 'string' ? notes.trim().slice(0, 500) : existing.notes,
        link_url: link_url !== undefined ? sanitizeSafeHttpUrl(link_url) : existing.link_url,
        image_url: image_url !== undefined ? sanitizeSafeMediaPath(image_url) : existing.image_url,
        price_label: typeof price_label === 'string' ? price_label.trim().slice(0, 40) : existing.price_label,
        priority: ['low', 'medium', 'high'].includes(priority) ? priority : existing.priority,
        status: nextStatus,
        claimed_by: nextClaimed,
        hearts_json: JSON.stringify(hearts),
        updated_at: now,
      })
      .where(and(eq(bucketListItems.id, itemId), eq(bucketListItems.couple_id, coupleId)))
      .returning();

    broadcastToCouple(coupleId, 'bucket:updated', { action: 'update', id: itemId });
    res.json({ item: updated });
  } catch (err) {
    sendError(res, 500, 'Could not update bucket list item.', err);
  }
});

app.delete('/api/bucket-list/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const itemId = String(req.params.id);
    const deleted = await db
      .delete(bucketListItems)
      .where(and(eq(bucketListItems.id, itemId), eq(bucketListItems.couple_id, coupleId)))
      .returning({ id: bucketListItems.id });
    if (deleted.length === 0) {
      res.status(404).json({ error: 'Bucket list item not found.' });
      return;
    }
    broadcastToCouple(coupleId, 'bucket:updated', { action: 'delete', id: itemId });
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete bucket list item.', err);
  }
});

// --- 19. Our Notes — A Private Collection of Words (Strict Draft / Scheduled / Open-When Ownership & Privacy) ---
const NOTE_CATEGORIES = [
  'love_messages',
  'appreciation',
  'encouragement',
  'favourite_quotes',
  'open_when',
  'memory_notes',
  'scheduled',
] as const;

const NOTE_THEMES = ['blush_cream', 'lavender_mist', 'petal_rose', 'golden_linen', 'midnight_velvet'] as const;

function isNoteScheduledLocked(row: typeof coupleNotes.$inferSelect): boolean {
  if (!row.scheduled_at) return false;
  const t = new Date(row.scheduled_at).getTime();
  return !Number.isNaN(t) && t > Date.now();
}

function formatNoteForViewer(row: typeof coupleNotes.$inferSelect, viewerId: string) {
  const isAuthor = row.author_id === viewerId;
  const scheduledLocked = isNoteScheduledLocked(row);
  const openWhenLocked = row.category === 'open_when' && !row.opened_at;

  if (!isAuthor && openWhenLocked) {
    return {
      ...row,
      content: '',
      image_url: '',
      linked_memory_id: null,
      linked_date_id: null,
      isLockedForRecipient: true,
      isScheduledLocked: false,
    };
  }

  return {
    ...row,
    isLockedForRecipient: !isAuthor && openWhenLocked,
    isScheduledLocked: scheduledLocked,
  };
}

app.get('/api/notes', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const viewerId = req.auth!.userId;
    const nowIso = new Date().toISOString();

    // Release any mature scheduled notes with privacy-preserving lock-screen-safe notifications
    const dueScheduled = await db
      .select()
      .from(coupleNotes)
      .where(
        and(
          eq(coupleNotes.couple_id, coupleId),
          eq(coupleNotes.is_draft, 0),
          eq(coupleNotes.scheduled_notified, 0),
          lte(coupleNotes.scheduled_at, nowIso)
        )
      );

    for (const note of dueScheduled) {
      if (!note.scheduled_at) continue;
      const targetRecipient = note.recipient_id || (await getPartnerId(coupleId, note.author_id));
      await db.update(coupleNotes).set({ scheduled_notified: 1 }).where(eq(coupleNotes.id, note.id));
      if (targetRecipient) {
        const [author] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, note.author_id)).limit(1);
        await createNotification(
          coupleId,
          targetRecipient,
          'notes',
          'A Scheduled Note Unlocked',
          `${author?.display_name || 'Your partner'} left a timed note for today in Our Notes. Open EverUs to read it.`
        );
      }
    }

    const allRows = await db
      .select()
      .from(coupleNotes)
      .where(eq(coupleNotes.couple_id, coupleId))
      .orderBy(desc(coupleNotes.created_at));

    const visibleNotes = allRows
      .filter((row) => {
        if (row.author_id === viewerId) return true;
        if (row.is_draft === 1) return false;
        if (isNoteScheduledLocked(row)) return false;
        return true;
      })
      .map((row) => formatNoteForViewer(row, viewerId));

    res.json({ notes: visibleNotes });
  } catch (err) {
    sendError(res, 500, 'Could not load Our Notes.', err);
  }
});

app.post('/api/notes', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const authorId = req.auth!.userId;
    const {
      category,
      title,
      content,
      open_when_prompt,
      scheduled_at,
      is_draft,
      background_theme,
      image_url,
      linked_memory_id,
      linked_date_id,
    } = req.body || {};

    if (typeof title !== 'string' || !title.trim() || typeof content !== 'string' || !content.trim()) {
      res.status(400).json({ error: 'Note title and message are required.' });
      return;
    }

    const validCat = NOTE_CATEGORIES.includes(category) ? category : 'love_messages';
    const validTheme = NOTE_THEMES.includes(background_theme) ? background_theme : 'blush_cream';
    const draftFlag = is_draft === true ? 1 : 0;
    const partnerId = await getPartnerId(coupleId, authorId);
    const cleanSchedule =
      validCat === 'scheduled' && typeof scheduled_at === 'string' && scheduled_at.trim() ? scheduled_at.trim() : null;
    const isFutureSchedule = Boolean(cleanSchedule && new Date(cleanSchedule).getTime() > Date.now());
    const now = new Date().toISOString();

    const [created] = await db
      .insert(coupleNotes)
      .values({
        id: crypto.randomUUID(),
        couple_id: coupleId,
        author_id: authorId,
        recipient_id: partnerId,
        category: validCat,
        title: title.trim().slice(0, 120),
        content: content.trim().slice(0, 5000),
        open_when_prompt:
          validCat === 'open_when'
            ? String(open_when_prompt || title).trim().slice(0, 140)
            : String(open_when_prompt || '').trim().slice(0, 140),
        opened_at: null,
        scheduled_at: cleanSchedule,
        scheduled_notified: cleanSchedule && !isFutureSchedule && draftFlag === 0 ? 1 : 0,
        is_draft: draftFlag,
        background_theme: validTheme,
        image_url: sanitizeSafeMediaPath(image_url),
        linked_memory_id: typeof linked_memory_id === 'string' && linked_memory_id ? linked_memory_id : null,
        linked_date_id: typeof linked_date_id === 'string' && linked_date_id ? linked_date_id : null,
        reactions_json: '{}',
        favorited_by_json: '[]',
        archived_by_json: '[]',
        created_at: now,
        updated_at: now,
      })
      .returning();

    if (draftFlag === 0 && !isFutureSchedule && partnerId) {
      const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, authorId)).limit(1);
      // Lock-screen safe notification: NEVER reveal note title or contents
      await createNotification(
        coupleId,
        partnerId,
        'notes',
        validCat === 'open_when' ? 'New Open When Envelope' : 'New Private Note in Our Notes',
        `${me?.display_name || 'Your partner'} left something heartfelt for you in Our Notes. Open EverUs to see it.`
      );
    }

    if (draftFlag === 0 && !isFutureSchedule) {
      broadcastToCouple(coupleId, 'note:updated', { action: 'create', id: created.id });
    }
    res.status(201).json({ note: formatNoteForViewer(created, authorId) });
  } catch (err) {
    sendError(res, 500, 'Could not save note.', err);
  }
});

app.patch('/api/notes/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const viewerId = req.auth!.userId;
    const noteId = String(req.params.id);

    const [existing] = await db
      .select()
      .from(coupleNotes)
      .where(and(eq(coupleNotes.id, noteId), eq(coupleNotes.couple_id, coupleId)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Note not found.' });
      return;
    }

    const isAuthor = existing.author_id === viewerId;
    if (!isAuthor && (existing.is_draft === 1 || isNoteScheduledLocked(existing))) {
      res.status(403).json({ error: 'This private note is not accessible yet.' });
      return;
    }

    const {
      category,
      title,
      content,
      open_when_prompt,
      scheduled_at,
      is_draft,
      background_theme,
      image_url,
      linked_memory_id,
      linked_date_id,
      toggleFavorite,
      toggleArchive,
      reactionEmoji,
    } = req.body || {};

    const wantsAuthorEdit =
      category !== undefined ||
      title !== undefined ||
      content !== undefined ||
      open_when_prompt !== undefined ||
      scheduled_at !== undefined ||
      is_draft !== undefined ||
      background_theme !== undefined ||
      image_url !== undefined ||
      linked_memory_id !== undefined ||
      linked_date_id !== undefined;

    if (wantsAuthorEdit && !isAuthor) {
      res.status(403).json({ error: 'Only the note author can edit its wording or schedule.' });
      return;
    }

    let favs = JSON.parse(existing.favorited_by_json || '[]') as string[];
    if (toggleFavorite) {
      favs = favs.includes(viewerId) ? favs.filter((id) => id !== viewerId) : [...favs, viewerId];
    }

    let archived = JSON.parse(existing.archived_by_json || '[]') as string[];
    if (toggleArchive) {
      archived = archived.includes(viewerId) ? archived.filter((id) => id !== viewerId) : [...archived, viewerId];
    }

    const reactions = JSON.parse(existing.reactions_json || '{}') as Record<string, string[]>;
    if (typeof reactionEmoji === 'string' && reactionEmoji.trim()) {
      const emoji = reactionEmoji.trim().slice(0, 12);
      const list = reactions[emoji] || [];
      reactions[emoji] = list.includes(viewerId) ? list.filter((id) => id !== viewerId) : [...list, viewerId];
      if (reactions[emoji].length === 0) delete reactions[emoji];
    }

    const nextDraft = isAuthor && typeof is_draft === 'boolean' ? (is_draft ? 1 : 0) : existing.is_draft;
    const nextCategory = isAuthor && NOTE_CATEGORIES.includes(category) ? category : existing.category;
    const nextSchedule =
      isAuthor && scheduled_at !== undefined
        ? typeof scheduled_at === 'string' && scheduled_at.trim()
          ? scheduled_at.trim()
          : null
        : existing.scheduled_at;
    const publishedFromDraft = isAuthor && existing.is_draft === 1 && nextDraft === 0;
    const now = new Date().toISOString();

    const [updated] = await db
      .update(coupleNotes)
      .set({
        category: nextCategory,
        title: isAuthor && typeof title === 'string' && title.trim() ? title.trim().slice(0, 120) : existing.title,
        content: isAuthor && typeof content === 'string' && content.trim() ? content.trim().slice(0, 5000) : existing.content,
        open_when_prompt:
          isAuthor && typeof open_when_prompt === 'string' ? open_when_prompt.trim().slice(0, 140) : existing.open_when_prompt,
        scheduled_at: nextSchedule,
        is_draft: nextDraft,
        background_theme: isAuthor && NOTE_THEMES.includes(background_theme) ? background_theme : existing.background_theme,
        image_url: isAuthor && image_url !== undefined ? sanitizeSafeMediaPath(image_url) : existing.image_url,
        linked_memory_id:
          isAuthor && linked_memory_id !== undefined ? (linked_memory_id || null) : existing.linked_memory_id,
        linked_date_id: isAuthor && linked_date_id !== undefined ? (linked_date_id || null) : existing.linked_date_id,
        favorited_by_json: JSON.stringify(favs),
        archived_by_json: JSON.stringify(archived),
        reactions_json: JSON.stringify(reactions),
        updated_at: now,
      })
      .where(and(eq(coupleNotes.id, noteId), eq(coupleNotes.couple_id, coupleId)))
      .returning();

    if (publishedFromDraft && !(nextSchedule && new Date(nextSchedule).getTime() > Date.now())) {
      const partnerId = await getPartnerId(coupleId, viewerId);
      if (partnerId) {
        const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, viewerId)).limit(1);
        await createNotification(
          coupleId,
          partnerId,
          'notes',
          'New Private Note in Our Notes',
          `${me?.display_name || 'Your partner'} shared a heartfelt note in Our Notes. Open EverUs to read it.`
        );
      }
    }

    if (updated.is_draft === 0) {
      broadcastToCouple(coupleId, 'note:updated', { action: 'update', id: noteId });
    }
    res.json({ note: formatNoteForViewer(updated, viewerId) });
  } catch (err) {
    sendError(res, 500, 'Could not update note.', err);
  }
});

app.post('/api/notes/:id/open', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const viewerId = req.auth!.userId;
    const noteId = String(req.params.id);

    const [existing] = await db
      .select()
      .from(coupleNotes)
      .where(and(eq(coupleNotes.id, noteId), eq(coupleNotes.couple_id, coupleId)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Note not found.' });
      return;
    }
    if (existing.is_draft === 1 && existing.author_id !== viewerId) {
      res.status(403).json({ error: 'Cannot open an unpublished draft.' });
      return;
    }
    if (existing.category !== 'open_when') {
      res.status(400).json({ error: 'Only Open When notes require unlocking.' });
      return;
    }

    let updated = existing;
    if (!existing.opened_at) {
      const now = new Date().toISOString();
      const [row] = await db
        .update(coupleNotes)
        .set({ opened_at: now, updated_at: now })
        .where(eq(coupleNotes.id, noteId))
        .returning();
      updated = row;

      if (existing.author_id !== viewerId) {
        const [me] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, viewerId)).limit(1);
        await createNotification(
          coupleId,
          existing.author_id,
          'notes',
          'Open When Note Opened',
          `${me?.display_name || 'Your partner'} just opened your “${existing.open_when_prompt || 'Open When'}” note.`
        );
      }
      broadcastToCouple(coupleId, 'note:updated', { action: 'opened', id: noteId });
    }

    res.json({ note: formatNoteForViewer(updated, viewerId) });
  } catch (err) {
    sendError(res, 500, 'Could not open note.', err);
  }
});

app.delete('/api/notes/:id', requireAuth, requireCouple, async (req: AuthedRequest, res) => {
  try {
    const coupleId = req.auth!.coupleId!;
    const viewerId = req.auth!.userId;
    const noteId = String(req.params.id);

    const [existing] = await db
      .select()
      .from(coupleNotes)
      .where(and(eq(coupleNotes.id, noteId), eq(coupleNotes.couple_id, coupleId)))
      .limit(1);

    if (!existing) {
      res.status(404).json({ error: 'Note not found.' });
      return;
    }
    if (existing.author_id !== viewerId) {
      res.status(403).json({ error: 'Only the author of a note can delete it.' });
      return;
    }

    await db.delete(coupleNotes).where(and(eq(coupleNotes.id, noteId), eq(coupleNotes.author_id, viewerId)));
    if (existing.is_draft === 0) {
      broadcastToCouple(coupleId, 'note:updated', { action: 'delete', id: noteId });
    }
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not delete note.', err);
  }
});

// --- 20. EverUs AI (Strictly Personal Private Sanctuary Per Individual Partner) ---
function isRetryableGeminiError(err: unknown): boolean {
  const status = typeof err === 'object' && err !== null && 'status' in err ? Number((err as { status?: unknown }).status) : NaN;
  if ([429, 500, 502, 503, 504].includes(status)) return true;
  const msg = err instanceof Error ? err.message : String(err);
  return /429|500|502|503|504|timeout|ECONNRESET|temporarily|rate|unavailable|high demand|overloaded|resource_exhausted/i.test(msg);
}

async function withGeminiRetry<T>(fn: () => Promise<T>, maxAttempts = 2): Promise<T> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (!isRetryableGeminiError(err) || attempt === maxAttempts) break;
      await new Promise((resolve) => setTimeout(resolve, 350 * attempt * attempt));
    }
  }
  throw lastError;
}

app.get('/api/ai/messages', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const history = await db
      .select()
      .from(aiMessages)
      .where(eq(aiMessages.user_id, req.auth!.userId))
      .orderBy(asc(aiMessages.created_at))
      .limit(80);
    res.json({ messages: history });
  } catch (err) {
    sendError(res, 500, 'Could not load your private EverUs AI conversation.', err);
  }
});

app.delete('/api/ai/messages', requireAuth, async (req: AuthedRequest, res) => {
  try {
    await db.delete(aiMessages).where(eq(aiMessages.user_id, req.auth!.userId));
    res.json({ ok: true });
  } catch (err) {
    sendError(res, 500, 'Could not clear EverUs AI conversation.', err);
  }
});

app.post('/api/ai/chat', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const { message } = req.body || {};
    if (typeof message !== 'string' || !message.trim()) {
      res.status(400).json({ error: 'Message text is required.' });
      return;
    }

    const apiKey = process.env.GEMINI_API_KEY?.trim();
    if (!apiKey) {
      res.status(503).json({
        error: 'EverUs AI requires a configured GEMINI_API_KEY on the server.',
      });
      return;
    }

    const userId = req.auth!.userId;
    const cleanPrompt = message.trim().slice(0, 2500);
    const [me] = await db.select().from(users).where(eq(users.id, userId)).limit(1);

    let partnerName = 'their partner';
    let coupleContext = '';
    if (req.auth!.coupleId) {
      const [c] = await db.select().from(couples).where(eq(couples.id, req.auth!.coupleId)).limit(1);
      const partnerId = await getPartnerId(req.auth!.coupleId, userId);
      if (partnerId) {
        const [p] = await db.select({ display_name: users.display_name }).from(users).where(eq(users.id, partnerId)).limit(1);
        if (p?.display_name) partnerName = p.display_name;
      }
      if (c) {
        coupleContext = `Couple space: "${c.name}", anniversary/start date: ${c.start_date}.`;
      }
    }

    const recent = await db
      .select()
      .from(aiMessages)
      .where(eq(aiMessages.user_id, userId))
      .orderBy(desc(aiMessages.created_at))
      .limit(14);
    const orderedRecent = [...recent].reverse();

    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    const systemInstruction = `You are EverUs AI, a warm, friendly, empathetic private personal confidant inside the EverUs couples app.
You are speaking ONLY to ${me?.display_name || 'this user'} (${coupleContext} Partner's name: ${partnerName}).
Everything in this chat is 100% private to ${me?.display_name || 'this user'} and never shared with ${partnerName} unless the user taps a button to share or copy it.
Tone & Style:
- Sound like a caring, upbeat, emotionally wise best friend—never robotic or clinical.
- Use clean natural paragraphs and simple "- " bullet lists with optional **bold** highlights when listing ideas. Avoid "#" markdown headings.
- Help them draft heartfelt Love Notes or Open When letters, brainstorm creative dates (Spin for Us) or gift ideas (Our Bucket List), celebrate milestones, or navigate tough moments gently. Keep replies thoughtful, practical, and easy to act on.`;

    const contents = [
      ...orderedRecent.map((m) => ({
        role: m.role === 'assistant' ? ('model' as const) : ('user' as const),
        parts: [{ text: m.content }],
      })),
      { role: 'user' as const, parts: [{ text: cleanPrompt }] },
    ];

    const candidateModels = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'] as const;
    let response: Awaited<ReturnType<typeof ai.models.generateContent>> | null = null;
    let lastModelError: unknown;
    for (const model of candidateModels) {
      try {
        response = await withGeminiRetry(
          () =>
            ai.models.generateContent({
              model,
              contents,
              config: {
                systemInstruction,
              },
            }),
          2
        );
        if (response?.text?.trim()) break;
      } catch (modelErr) {
        lastModelError = modelErr;
        if (!isRetryableGeminiError(modelErr)) {
          throw modelErr;
        }
      }
    }
    if (!response) {
      throw lastModelError ?? new Error('EverUs AI is temporarily busy.');
    }

    const replyText = response.text?.trim();
    if (!replyText) {
      res.status(502).json({ error: 'EverUs AI returned an empty response. Please try again.' });
      return;
    }

    const userMsgTime = new Date().toISOString();
    const assistantMsgTime = new Date(Date.now() + 1).toISOString();

    const [savedUserMsg] = await db
      .insert(aiMessages)
      .values({
        id: crypto.randomUUID(),
        user_id: userId,
        couple_id: req.auth!.coupleId,
        role: 'user',
        content: cleanPrompt,
        created_at: userMsgTime,
      })
      .returning();

    const [savedAssistantMsg] = await db
      .insert(aiMessages)
      .values({
        id: crypto.randomUUID(),
        user_id: userId,
        couple_id: req.auth!.coupleId,
        role: 'assistant',
        content: replyText,
        created_at: assistantMsgTime,
      })
      .returning();

    res.status(201).json({
      userMessage: savedUserMsg,
      assistantMessage: savedAssistantMsg,
    });
  } catch (err) {
    const busy = isRetryableGeminiError(err);
    sendError(
      res,
      busy ? 503 : 502,
      busy
        ? 'EverUs AI is taking a quick breather right now—please try sending your message again in a moment.'
        : 'EverUs AI could not respond just now. Please try again.',
      err
    );
  }
});

// --- HTTP + WebSocket (Authenticated Connections, Authorized Room Subscriptions & Connection Management) ---
async function authorizeRoomSubscription(userId: string, roomName: string): Promise<{ ok: true; coupleId?: string } | { ok: false; error: string }> {
  if (typeof roomName !== 'string' || !roomName.trim()) {
    return { ok: false, error: 'Room name is required.' };
  }
  if (roomName === `user:${userId}`) {
    return { ok: true };
  }
  if (roomName.startsWith('couple:')) {
    const requestedCoupleId = roomName.slice('couple:'.length).trim();
    if (!requestedCoupleId) {
      return { ok: false, error: 'Invalid couple room identifier.' };
    }
    const isMember = await withRlsBypass(async () => {
      const [row] = await db
        .select({ couple_id: coupleMembers.couple_id })
        .from(coupleMembers)
        .where(and(eq(coupleMembers.couple_id, requestedCoupleId), eq(coupleMembers.user_id, userId)))
        .limit(1);
      return Boolean(row);
    });
    if (!isMember) {
      return { ok: false, error: 'You are not authorized to subscribe to this couple room.' };
    }
    return { ok: true, coupleId: requestedCoupleId };
  }
  return { ok: false, error: 'Unknown or unauthorized room scope.' };
}

async function startServer() {
  // Enforce PostgreSQL FORCE ROW LEVEL SECURITY across all tenant/personal tables before serving traffic
  await ensurePostgresRlsPolicies();

  const httpServer = http.createServer(app);
  const wss = new WebSocketServer({
    server: httpServer,
    path: '/ws',
    maxPayload: 64 * 1024,
  });

  // WS Heartbeat (Ping/Pong) to evict dead half-open connections cleanly
  const wsHeartbeatTimer = setInterval(() => {
    for (const sockets of userSockets.values()) {
      for (const client of sockets) {
        if (!client.isAlive) {
          unregisterWsClient(client);
          client.ws.terminate();
          continue;
        }
        client.isAlive = false;
        if (client.ws.readyState === WebSocket.OPEN) {
          client.ws.ping();
        }
      }
    }
  }, 25000);
  wsHeartbeatTimer.unref();

  const lagTimer = setInterval(sampleEventLoopLag, 5000);
  lagTimer.unref();

  const backupTimer = setInterval(() => {
    runLogicalDatabaseBackup('scheduled').catch(() => {});
  }, 6 * 60 * 60 * 1000);
  backupTimer.unref();

  wss.on('connection', async (ws, req) => {
    wsMetrics.totalConnections += 1;
    let clientReady = false;
    let client: ConnectedClient | null = null;
    const preAuthQueue: string[] = [];

    const handleWsMessage = async (rawStr: string) => {
      if (!client) return;
      try {
        const nowMs = Date.now();
        if (nowMs - client.msgWindowStart > WS_RATE_WINDOW_MS) {
          client.msgWindowStart = nowMs;
          client.msgCount = 0;
        }
        client.msgCount += 1;
        wsMetrics.messagesReceived += 1;
        if (client.msgCount > WS_RATE_MAX_MSGS) {
          wsMetrics.droppedRateLimited += 1;
          safeWsSend(ws, JSON.stringify({ event: 'ws:error', payload: { code: 'RATE_LIMITED', error: 'Too many messages.' } }));
          return;
        }

        const data = JSON.parse(rawStr);
        const ev = data?.event;

        // Explicit Room Subscription Authorization Check
        if (ev === 'room:subscribe') {
          const roomName = String(data?.room || '');
          const authz = await authorizeRoomSubscription(client.userId, roomName);
          if (!authz.ok) {
            wsMetrics.rejectedRoomSubscriptions += 1;
            safeWsSend(
              ws,
              JSON.stringify({
                event: 'room:error',
                payload: { code: 'FORBIDDEN_ROOM', room: roomName, error: authz.error },
              })
            );
            return;
          }
          if (authz.coupleId) {
            client.coupleId = authz.coupleId;
          }
          addClientToRoom(client, roomName);
          safeWsSend(ws, JSON.stringify({ event: 'room:subscribed', payload: { room: roomName } }));
          return;
        }

        if (ev === 'room:unsubscribe') {
          const roomName = String(data?.room || '');
          removeClientFromRoom(client, roomName);
          safeWsSend(ws, JSON.stringify({ event: 'room:unsubscribed', payload: { room: roomName } }));
          return;
        }

        if (!client.coupleId || !client.subscribedRooms.has(`couple:${client.coupleId}`)) {
          wsMetrics.rejectedRoomSubscriptions += 1;
          safeWsSend(
            ws,
            JSON.stringify({
              event: 'room:error',
              payload: { code: 'NOT_SUBSCRIBED', error: 'Subscribe to your authorized couple space first.' },
            })
          );
          return;
        }

        if (ev === 'chat:typing') {
          broadcastToCouple(client.coupleId, 'chat:typing', { userId: client.userId, typing: Boolean(data.typing) }, client.userId);
        } else if (ev === 'presence:ping') {
          const pingAt = new Date().toISOString();
          await withRlsBypass(async () => {
            await db.update(users).set({ last_seen_at: pingAt }).where(eq(users.id, client!.userId));
            const currentPartnerId = await getPartnerId(client!.coupleId!, client!.userId);
            const [pRow] = currentPartnerId
              ? await db.select({ last_seen_at: users.last_seen_at }).from(users).where(eq(users.id, currentPartnerId)).limit(1)
              : [];
            safeWsSend(
              ws,
              JSON.stringify({
                event: 'presence:state',
                payload: {
                  partnerOnline: isUserOnline(currentPartnerId),
                  partnerLastSeen: pRow?.last_seen_at || null,
                },
                timestamp: pingAt,
              })
            );
          });
        } else if (ev === 'couple:nudge') {
          broadcastToCouple(
            client.coupleId,
            'couple:nudge',
            { userId: client.userId, emoji: typeof data.emoji === 'string' ? data.emoji.slice(0, 8) : '👋' },
            client.userId
          );
        } else if (ev === 'call:offer' || ev === 'call:answer' || ev === 'call:ice' || ev === 'call:reject' || ev === 'call:end') {
          const targetPartnerId = await withRlsBypass(() => getPartnerId(client!.coupleId!, client!.userId));
          if (ev === 'call:offer' && targetPartnerId && !isUserOnline(targetPartnerId)) {
            const [me] = await withRlsBypass(() =>
              db.select({ display_name: users.display_name }).from(users).where(eq(users.id, client!.userId)).limit(1)
            );
            await createNotification(
              client.coupleId,
              targetPartnerId,
              'messages',
              `Missed ${data.video ? 'Video' : 'Audio'} Call`,
              `${me?.display_name || 'Your partner'} tried calling you on EverUs.`
            );
            safeWsSend(ws, JSON.stringify({ event: 'call:unavailable', payload: { reason: 'Partner is offline right now.' } }));
            return;
          }
          broadcastToCouple(
            client.coupleId,
            ev,
            {
              fromUserId: client.userId,
              sdp: data.sdp,
              candidate: data.candidate,
              video: Boolean(data.video),
              callId: typeof data.callId === 'string' ? data.callId : undefined,
              reason: typeof data.reason === 'string' ? data.reason : undefined,
            },
            client.userId
          );
        }
      } catch {
        // Ignore malformed WS payloads
      }
    };

    // Attach synchronously so frames sent immediately after WS handshake are never dropped
    ws.on('message', (raw) => {
      const rawStr = String(raw);
      if (!clientReady) {
        if (preAuthQueue.length < 16) preAuthQueue.push(rawStr);
        return;
      }
      void handleWsMessage(rawStr);
    });

    try {
      const url = new URL(req.url || '/ws', `http://${req.headers.host || 'localhost'}`);
      const queryToken = url.searchParams.get('token');
      const queryFbToken = url.searchParams.get('fbToken')?.trim() || '';
      const cookies = parseCookies(req.headers.cookie);
      const rawToken = queryToken || cookies.everus_sid;

      if (!rawToken && !queryFbToken) {
        wsMetrics.rejectedConnections += 1;
        ws.close(1008, 'Authentication required');
        return;
      }

      let authResult: { userId: string; coupleId: string | null } | null = null;

      if (rawToken && isLikelyJwt(rawToken)) {
        try {
          const decoded = await adminAuth.verifyIdToken(rawToken);
          const fbEmail = (decoded.email || '').trim().toLowerCase();
          authResult = await withRlsBypass(async () => {
            let [u] = await db.select({ id: users.id }).from(users).where(eq(users.firebase_uid, decoded.uid)).limit(1);
            if (!u && fbEmail) {
              const [byEmail] = await db.select({ id: users.id }).from(users).where(eq(users.email, fbEmail)).limit(1);
              u = byEmail;
            }
            if (!u) return null;
            const [mem] = await db.select({ couple_id: coupleMembers.couple_id }).from(coupleMembers).where(eq(coupleMembers.user_id, u.id)).limit(1);
            return { userId: u.id, coupleId: mem?.couple_id || null };
          });
        } catch {
          wsMetrics.rejectedConnections += 1;
          ws.close(1008, 'Invalid Firebase token');
          return;
        }
      } else if (rawToken) {
        const session = await withRlsBypass(async () => {
          const [row] = await db
            .select({
              user_id: sessions.user_id,
              auth_method: sessions.auth_method,
              expires_at: sessions.expires_at,
              couple_id: coupleMembers.couple_id,
              firebase_uid: users.firebase_uid,
              user_email: users.email,
            })
            .from(sessions)
            .innerJoin(users, eq(users.id, sessions.user_id))
            .leftJoin(coupleMembers, eq(coupleMembers.user_id, sessions.user_id))
            .where(eq(sessions.token_hash, hashToken(rawToken)))
            .limit(1);
          return row || null;
        });

        if (!session || new Date(session.expires_at).getTime() < Date.now()) {
          wsMetrics.rejectedConnections += 1;
          ws.close(1008, 'Invalid or expired session');
          return;
        }

        if (queryFbToken) {
          const fbCheck = await verifyFirebaseTokenForUser(queryFbToken, session.firebase_uid, session.user_email);
          if (!fbCheck) {
            wsMetrics.rejectedConnections += 1;
            ws.close(1008, 'Invalid Firebase ID token');
            return;
          }
        } else if (session.auth_method === 'firebase') {
          wsMetrics.rejectedConnections += 1;
          ws.close(1008, 'Firebase ID token required');
          return;
        }

        authResult = { userId: session.user_id, coupleId: session.couple_id || null };
      }

      if (!authResult) {
        wsMetrics.rejectedConnections += 1;
        ws.close(1008, 'Authentication rejected');
        return;
      }

      client = {
        id: crypto.randomUUID(),
        ws,
        userId: authResult.userId,
        coupleId: authResult.coupleId,
        subscribedRooms: new Set<string>(),
        isAlive: true,
        msgWindowStart: Date.now(),
        msgCount: 0,
      };
      registerWsClient(client);

      ws.on('pong', () => {
        if (client) client.isAlive = true;
      });

      const connectedAt = new Date().toISOString();
      await withRlsBypass(async () => {
        await db.update(users).set({ last_seen_at: connectedAt }).where(eq(users.id, client!.userId));
        if (client!.coupleId) {
          const partnerId = await getPartnerId(client!.coupleId, client!.userId);
          const [partnerRow] = partnerId
            ? await db.select({ last_seen_at: users.last_seen_at }).from(users).where(eq(users.id, partnerId)).limit(1)
            : [];
          safeWsSend(
            ws,
            JSON.stringify({
              event: 'presence:state',
              payload: {
                partnerOnline: isUserOnline(partnerId),
                partnerLastSeen: partnerRow?.last_seen_at || null,
                authorizedRooms: [...client!.subscribedRooms],
              },
              timestamp: connectedAt,
            })
          );
        }
      });

      if (client.coupleId) {
        broadcastToCouple(
          client.coupleId,
          'presence:online',
          { userId: client.userId, online: true, lastSeen: connectedAt },
          client.userId
        );
      }

      clientReady = true;
      while (preAuthQueue.length > 0 && ws.readyState === WebSocket.OPEN) {
        const queued = preAuthQueue.shift()!;
        await handleWsMessage(queued);
      }

      const connectedClient = client;
      ws.on('close', async () => {
        const lastCoupleId = connectedClient.coupleId;
        unregisterWsClient(connectedClient);
        const offlineAt = new Date().toISOString();
        await withRlsBypass(() => db.update(users).set({ last_seen_at: offlineAt }).where(eq(users.id, connectedClient.userId))).catch(() => {});
        if (lastCoupleId && !isUserOnline(connectedClient.userId)) {
          broadcastToCouple(
            lastCoupleId,
            'presence:online',
            { userId: connectedClient.userId, online: false, lastSeen: offlineAt },
            connectedClient.userId
          );
        }
      });
    } catch {
      wsMetrics.rejectedConnections += 1;
      ws.close(1011, 'Server connection error');
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  let shuttingDown = false;
  const gracefulShutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[EverUs] Graceful shutdown initiated (${signal})...`);
    clearInterval(wsHeartbeatTimer);
    clearInterval(lagTimer);
    clearInterval(backupTimer);
    for (const sockets of userSockets.values()) {
      for (const client of sockets) {
        client.ws.close(1001, 'Server shutting down');
      }
    }
    httpServer.close(async () => {
      await pool.end().catch(() => {});
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`EverUs server running on http://0.0.0.0:${PORT}`);
    setTimeout(() => {
      runLogicalDatabaseBackup('startup').catch(() => {});
    }, 1500).unref();
  });
}

startServer().catch((err) => {
  console.error('Failed to start EverUs server:', err);
  process.exit(1);
});
