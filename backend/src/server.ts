import 'dotenv/config';
import express, { type RequestHandler, type ErrorRequestHandler, type Response } from 'express';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import argon2 from 'argon2';
import { randomBytes, createHash } from 'node:crypto';
import { z } from 'zod';
import { and, eq, gt ,lt} from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import { companies, users, sessions } from './schema';

const db = drizzle(process.env.DATABASE_URL!);
const app = express();
app.use(express.json(), cookieParser());

const Credentials = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email()),
  password: z.string().min(8).max(128),
});
const Signup = Credentials.extend({ companyName: z.string().trim().min(2).max(80) });

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const WEEK = 7 * 24 * 60 * 60 * 1000;
const DUMMY_HASH = await argon2.hash('dummy-password');

async function startSession(res: Response, userId: string) {
  const token = randomBytes(32).toString('hex');
  await db.insert(sessions).values({
    tokenHash: sha(token), userId, expiresAt: new Date(Date.now() + WEEK),
  });
  res.cookie('session', token, {
    httpOnly: true, sameSite: 'lax', maxAge: WEEK,
    secure: process.env.NODE_ENV === 'production',
  });
}

const requireAuth: RequestHandler = async (req, res, next) => {
  const token = req.cookies.session;
  if (!token) return void res.status(401).json({ error: 'Not logged in' });
  const [user] = await db
    .select({ id: users.id, companyId: users.companyId, email: users.email, role: users.role })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(and(eq(sessions.tokenHash, sha(token)), gt(sessions.expiresAt, new Date())));
  if (!user) return void res.status(401).json({ error: 'Session expired' });
  res.locals.user = user;
  next();
};

app.post('/auth/signup', async (req, res) => {
  const data = Signup.parse(req.body);
  const passwordHash = await argon2.hash(data.password);
  const userId = await db.transaction(async (tx) => {
    const [company] = await tx.insert(companies).values({ name: data.companyName }).returning();
    const [user] = await tx.insert(users).values({
      companyId: company.id, email: data.email, passwordHash, role: 'admin',
    }).returning();
    return user.id;
  });
  await startSession(res, userId);
  res.status(201).json({ ok: true });
});

app.post('/auth/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 }), async (req, res) => {
  const data = Credentials.parse(req.body);
  const [user] = await db.select().from(users).where(eq(users.email, data.email));
  const ok = await argon2.verify(user?.passwordHash ?? DUMMY_HASH, data.password);
  if (!user || !ok) return void res.status(401).json({ error: 'Wrong email or password' });
  await startSession(res, user.id);
  res.json({ ok: true });
});

app.post('/auth/logout', async (req, res) => {
  const token = req.cookies.session;
  if (token) await db.delete(sessions).where(eq(sessions.tokenHash, sha(token)));
  res.clearCookie('session').json({ ok: true });
});

app.get('/auth/me', requireAuth, (_req, res) => void res.json(res.locals.user));

app.post('/users', requireAuth, async (req, res) => {
  const me = res.locals.user;
  if (me.role !== 'admin') return void res.status(403).json({ error: 'Not allowed' });
  const data = Credentials.parse(req.body);
  await db.insert(users).values({
    companyId: me.companyId, // from the session, never from the request body
    email: data.email,
    passwordHash: await argon2.hash(data.password),
  });
  res.status(201).json({ ok: true });
});

const onError: ErrorRequestHandler = (err, _req, res, _next) => {
  if (err instanceof z.ZodError) return void res.status(400).json({ error: err.issues });
  if ((err.cause?.code ?? err.code) === '23505') return void res.status(409).json({ error: 'Email already used' });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong' });
};
app.use(onError);
const HOUR = 60 * 60 * 1000;

//used to delete all expired sessions every hour
setInterval(async () => {
  try {
    await db.delete(sessions).where(lt(sessions.expiresAt, new Date()));
  } catch (err) {
    console.error('Session cleanup failed', err);
  }
}, HOUR);


app.listen(3000, () => console.log('http://localhost:3000'));