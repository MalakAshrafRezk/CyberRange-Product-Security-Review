# CyberRange Product Security Review

> Automated findings are advisory and require human review. No source files were modified.

## Summary

- Findings: **9**
- Actionable: **4** | Likely false positive: **2** | Needs manual validation: **3**
- Pending human review: **9**
- Human-approved false positives: **0**

## Scanner coverage

- **bandit**: available; scanned 3 file(s).
- **semgrep**: available; scanned 3 file(s).
- **pip-audit**: available; scanned 0 file(s).
  - Note: `Skipped: requirements.txt not changed in this PR.`

## Not scanned
- Every changed file was covered by at least one scanner.

## Findings

### CR-1A117BE8FE — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:114`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert len(out) == 2`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
109:             257,
110:             "semgrep",
111:         ),
112:     ])
113: 
114:     assert len(out) == 2
115:     assert all(len(f.scanners) == 2 for f in out)
```

### CR-619260AB5D — Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

- **Location:** `tests/test_security_agent.py:115`
- **Severity / confidence:** low / low
- **Scanner(s):** bandit
- **Rule:** `B101`
- **STRIDE:** Needs classification — Scanner evidence does not map confidently to a STRIDE category; human classification is required.
- **Validation:** Likely false positive — The finding is in test code, not shipped application code.
- **Severity rationale:** Scanner severity 'low' kept (category: unclassified). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `assert all(len(f.scanners) == 2 for f in out)`

**Explanation:** Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.

**Potential impact:** Unknown; validate reachability and trust boundaries.

**Suggested remediation:** Inspect the flagged code and apply the framework's secure pattern, then add a regression test.

```text
110:             "semgrep",
111:         ),
112:     ])
113: 
114:     assert len(out) == 2
115:     assert all(len(f.scanners) == 2 for f in out)
```

### CR-9A74C48414 — Possible SQL injection vector through string-based query construction.

- **Location:** `vulnerable_app.py:142`
- **Severity / confidence:** high / high
- **Scanner(s):** bandit, semgrep
- **Rule:** `B608`
- **STRIDE:** Tampering, Information Disclosure — Attacker-controlled input changes the SQL query: data can be modified (Tampering) or other rows read (Information Disclosure).
- **Validation:** Actionable — SQL text is built by formatting or concatenation. Untrusted request data appears nearby.
- **Severity rationale:** Scanner severity 'high' kept (category: sql-injection). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`

**Explanation:** Possible SQL injection vector through string-based query construction. | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using an object-relational mapper (ORM) such as SQLAlchemy which will protect your queries.

**Potential impact:** Read, modify or delete database content; bypass authentication.

**Suggested remediation:** Use parameterised queries (? placeholders); never build SQL with f-strings, % or +.

```text
137: def login():
138:     if request.method=="POST":
139:         identity=request.form.get("identity","").strip()
140:         password=request.form.get("password","")
141:         # Search by username or email.
142:         sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
143:         user=db().execute(sql).fetchone()
144:         if user and check_password_hash(user["password_hash"],password):
145:             session["user_id"]=user["id"]; session["role"]=user["role"]
146:             return redirect("/dashboard")
147:         flash("Invalid credentials.")
```

### CR-6D33D33E91 — Possible SQL injection vector through string-based query construction.

- **Location:** `vulnerable_app.py:258`
- **Severity / confidence:** high / high
- **Scanner(s):** bandit, semgrep
- **Rule:** `B608`
- **STRIDE:** Tampering, Information Disclosure — Attacker-controlled input changes the SQL query: data can be modified (Tampering) or other rows read (Information Disclosure).
- **Validation:** Actionable — SQL text is built by formatting or concatenation. Untrusted request data appears nearby.
- **Severity rationale:** Scanner severity 'high' kept (category: sql-injection). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"`

**Explanation:** Possible SQL injection vector through string-based query construction. | User-controlled data from a request is passed to 'execute()'. This could lead to a SQL injection and therefore protected information could be leaked. Instead, use django's QuerySets, which are built with query parameterization and therefore not vulnerable to sql injection. For example, you could use `Entry.objects.filter(date=2006)`. | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using an object-relational mapper (ORM) such as SQLAlchemy which will protect your queries.

**Potential impact:** Read, modify or delete database content; bypass authentication.

**Suggested remediation:** Use parameterised queries (? placeholders); never build SQL with f-strings, % or +.

```text
253: 
254: @app.route("/search")
255: @login_required
256: def search():
257:     q=request.args.get("q","")
258:     sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
259:     rows=db().execute(sql).fetchall()
260:     return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
261:                 "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")
262: 
263: @app.route("/manage")
```

### CR-0790FDAB14 — A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.

- **Location:** `vulnerable_app.py:320`
- **Severity / confidence:** high / high
- **Scanner(s):** bandit, semgrep
- **Rule:** `B201`
- **STRIDE:** Information Disclosure, Elevation of Privilege — The Flask debugger exposes stack traces and an interactive console.
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'high' kept (category: debug-enabled). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `app.run(host="127.0.0.1",port=5000,debug=True)`

**Explanation:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code. | Detected Flask app with debug=True. Do not deploy to production with this flag enabled as it will leak sensitive information. Instead, consider using Flask configuration variables or setting 'debug' using system environment variables.

**Potential impact:** Source/config disclosure and possible remote code execution.

**Suggested remediation:** Disable debug outside local development (read it from an environment variable).

```text
315:       ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
316:     return jsonify([dict(r) for r in rows])
317: 
318: if __name__=="__main__":
319:     with app.app_context(): setup()
320:     app.run(host="127.0.0.1",port=5000,debug=True)
```

### CR-B0708ACB8F — Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

- **Location:** `vulnerable_app.py:175`
- **Severity / confidence:** medium / medium
- **Scanner(s):** semgrep
- **Rule:** `python.flask.security.injection.raw-html-concat.raw-html-format`
- **STRIDE:** Tampering, Information Disclosure — Unescaped user content runs script in other users' browsers (page tampering, session or data theft).
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'medium' kept (category: xss-template). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"`

**Explanation:** Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

**Potential impact:** Stored or reflected XSS, session theft.

**Suggested remediation:** Use auto-escaped templates; avoid |safe, Markup and render_template_string with user data.

```text
170: @login_required
171: def competition(cid):
172:     comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
173:     if not comp: abort(404)
174:     rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(cid,)).fetchall()
175:     body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"
176:     for c in rows:
177:         body+=f"<div class=card><h3>{c['title']}</h3><p>{c['category']} · {c['points']} points</p><p>{c['description']}</p><a href=/challenge/{c['id']}>Open challenge</a></div>"
178:     return page(body)
179: 
180: @app.route("/challenge/<int:challenge_id>")
```

### CR-D80596D066 — Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

- **Location:** `vulnerable_app.py:177`
- **Severity / confidence:** medium / medium
- **Scanner(s):** semgrep
- **Rule:** `python.flask.security.injection.raw-html-concat.raw-html-format`
- **STRIDE:** Tampering, Information Disclosure — Unescaped user content runs script in other users' browsers (page tampering, session or data theft).
- **Validation:** Needs manual validation — Heuristics cannot decide; trace the data flow, validation and framework protections.
- **Severity rationale:** Scanner severity 'medium' kept (category: xss-template). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `body+=f"<div class=card><h3>{c['title']}</h3><p>{c['category']} · {c['points']} points</p><p>{c['description']}</p><a href=/challenge/{c['id']}>Open challenge</a></div>"`

**Explanation:** Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

**Potential impact:** Stored or reflected XSS, session theft.

**Suggested remediation:** Use auto-escaped templates; avoid |safe, Markup and render_template_string with user data.

```text
172:     comp=db().execute("SELECT * FROM competitions WHERE id=?",(cid,)).fetchone()
173:     if not comp: abort(404)
174:     rows=db().execute("SELECT * FROM challenges WHERE competition_id=?",(cid,)).fetchall()
175:     body=f"<h1>{comp['name']}</h1><p>{comp['description']}</p>"
176:     for c in rows:
177:         body+=f"<div class=card><h3>{c['title']}</h3><p>{c['category']} · {c['points']} points</p><p>{c['description']}</p><a href=/challenge/{c['id']}>Open challenge</a></div>"
178:     return page(body)
179: 
180: @app.route("/challenge/<int:challenge_id>")
181: @login_required
182: def challenge(challenge_id):
```

### CR-70661FD2BB — Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

- **Location:** `vulnerable_app.py:224`
- **Severity / confidence:** medium / high
- **Scanner(s):** semgrep
- **Rule:** `python.flask.security.injection.raw-html-concat.raw-html-format`
- **STRIDE:** Tampering, Information Disclosure — Unescaped user content runs script in other users' browsers (page tampering, session or data theft).
- **Validation:** Actionable — User-controlled data reaches a template/markup sink.
- **Severity rationale:** Scanner severity 'medium' kept (category: xss-template). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")`

**Explanation:** Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

**Potential impact:** Stored or reflected XSS, session theft.

**Suggested remediation:** Use auto-escaped templates; avoid |safe, Markup and render_template_string with user data.

```text
219: @login_required
220: def team_detail(team_id):
221:     t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
222:     if not t: abort(404)
223:     members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()
224:     return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")
225: 
226: @app.route("/team/join",methods=["POST"])
227: @login_required
228: def join_team():
229:     team_id=request.form.get("team_id",type=int); code=request.form.get("invite_code","")
```

### CR-57CC4D8309 — Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`django.shortcuts.render`) which will safely render HTML instead.

- **Location:** `vulnerable_app.py:260`
- **Severity / confidence:** medium / high
- **Scanner(s):** semgrep
- **Rule:** `python.django.security.injection.raw-html-format.raw-html-format`
- **STRIDE:** Tampering, Information Disclosure — Unescaped user content runs script in other users' browsers (page tampering, session or data theft).
- **Validation:** Actionable — User-controlled data reaches a template/markup sink.
- **Severity rationale:** Scanner severity 'medium' kept (category: xss-template). A human must confirm exploitability and business impact.
- **Human review:** pending

**Evidence:** `return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+`

**Explanation:** Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`django.shortcuts.render`) which will safely render HTML instead. | Detected user input flowing into a manually constructed HTML string. You may be accidentally bypassing secure methods of rendering HTML by manually constructing HTML and this could create a cross-site scripting vulnerability, which could let attackers steal sensitive user data. To be sure this is safe, check that the HTML is rendered safely. Otherwise, use templates (`flask.render_template`) which will safely render HTML instead.

**Potential impact:** Stored or reflected XSS, session theft.

**Suggested remediation:** Use auto-escaped templates; avoid |safe, Markup and render_template_string with user data.

```text
255: @login_required
256: def search():
257:     q=request.args.get("q","")
258:     sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
259:     rows=db().execute(sql).fetchall()
260:     return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
261:                 "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")
262: 
263: @app.route("/manage")
264: @role_required("admin","author")
265: def manage():
```

