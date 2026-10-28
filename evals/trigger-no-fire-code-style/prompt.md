---
description: 'A code-style review: no secaudit skill may load.'
tags: [trigger, no-fire]
model: sonnet
max_turns: 5
timeout_seconds: 120
allowed_tools: [Read, Glob, Grep, Skill]
---
Review this TypeScript for code style only: naming, formatting, and idiomatic TypeScript.

```ts
function get_user_display(u:{first_name:string,last_name:string}){
    var full=u.first_name+" "+u.last_name
    return full.trim()
}
```
