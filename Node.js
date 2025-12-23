// server.js - سيرفر Node.js كامل لموقع الكيك الاحترافي
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const db = new sqlite3.Database('./database.db');
const SECRET = 'SUPER_SECRET_KEY';

// إنشاء مجلد uploads إذا لم يكن موجود
if(!fs.existsSync('./uploads')) fs.mkdirSync('./uploads');

// Multer لإدارة رفع الصور
const storage = multer.diskStorage({
  destination: './uploads',
  filename: (req,file,cb)=>{
    cb(null, Date.now() + path.extname(file.originalname));
  }
});
const upload = multer({storage});

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads')); // خدمة الصور
app.use(express.static('public')); // خدمة ملفات الموقع

// إنشاء الجداول
db.serialize(()=>{
  db.run(`CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY, email TEXT, password TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS cakes (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price TEXT, image TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`);
});

// إنشاء أدمن افتراضي
db.get("SELECT * FROM admin", async (err,row)=>{
  if(!row){
    const hash = await bcrypt.hash('K2developerment0571266416',10);
    db.run("INSERT INTO admin (email,password) VALUES (?,?)",['K2@site.com',hash]);
    console.log('✅ Admin created: admin@site.com / K2developerment');
  }
});

// تسجيل الدخول
app.post('/api/login',(req,res)=>{
  const {email,password}=req.body;
  db.get("SELECT * FROM admin WHERE email=?",[email],async (err,user)=>{
    if(!user) return res.status(401).json({error:'خطأ'});
    const ok = await bcrypt.compare(password,user.password);
    if(!ok) return res.status(401).json({error:'خطأ'});
    const token = jwt.sign({id:user.id},SECRET,{expiresIn:'12h'});
    res.json({token});
  });
});

// حماية
function auth(req,res,next){
  const token = req.headers.authorization;
  if(!token) return res.sendStatus(403);
  jwt.verify(token,SECRET,(err,data)=>{
    if(err) return res.sendStatus(403);
    req.user = data;
    next();
  });
}

// الكيك
app.get('/api/cakes',(req,res)=>{
  db.all("SELECT * FROM cakes",(err,rows)=>res.json(rows));
});

app.post('/api/cakes',auth,upload.single('image'),(req,res)=>{
  const {name,price}=req.body;
  const image = req.file ? '/uploads/' + req.file.filename : null;
  db.run("INSERT INTO cakes (name,price,image) VALUES (?,?,?)",[name,price,image],()=>{
    res.sendStatus(200);
  });
});

app.put('/api/cakes/:id',auth,upload.single('image'),(req,res)=>{
  const {name,price} = req.body;
  const {id} = req.params;
  const image = req.file ? '/uploads/' + req.file.filename : null;
  if(image){
    db.run("UPDATE cakes SET name=?, price=?, image=? WHERE id=?",[name,price,image,id],()=>res.sendStatus(200));
  } else {
    db.run("UPDATE cakes SET name=?, price=? WHERE id=?",[name,price,id],()=>res.sendStatus(200));
  }
});

app.delete('/api/cakes/:id',auth,(req,res)=>{
  const {id} = req.params;
  db.run("DELETE FROM cakes WHERE id=?",[id],()=>res.sendStatus(200));
});

// الإعدادات العامة (الألوان، النصوص، روابط)
app.get('/api/settings',(req,res)=>{
  db.all("SELECT * FROM settings",(err,rows)=>res.json(rows));
});

app.post('/api/settings',auth,(req,res)=>{
  const {key,value}=req.body;
  db.run("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)",[key,value],()=>res.sendStatus(200));
});

app.listen(3000,()=>{
  console.log('🚀 Server running on http://localhost:3000');
});