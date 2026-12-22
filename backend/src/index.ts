import express from "express"
import pg from "pg"
import {Redis} from "ioredis"

const db=new pg.Pool({
    connectionString:"postgres://admin:localdevonly@localhost:5432/app",
});

const redis=new Redis("redis://localhost:6379");
const app=express();

app.get("/health",async(_req,res)=>{
    await db.query("select 1");
    await redis.ping();

    res.json({ok:true});
});

app.listen(3000);
