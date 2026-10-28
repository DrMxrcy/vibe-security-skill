---
description: '''Is this safe to ship?'' must load a secaudit skill.'
tags: [trigger, fire, audit, web-vulns]
model: sonnet
max_turns: 15
timeout_seconds: 300
allowed_tools: [Read, Glob, Grep, Skill]
---
Is this safe to ship?

```js
app.post('/api/avatar', upload.single('file'), async (req, res) => {
  const dest = path.join(__dirname, 'public', 'avatars', req.body.filename);
  await fs.promises.writeFile(dest, req.file.buffer);
  res.json({ url: `/avatars/${req.body.filename}` });
});
```
