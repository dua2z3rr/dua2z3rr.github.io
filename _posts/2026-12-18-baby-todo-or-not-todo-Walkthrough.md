---
title: baby todo or not todo - HTB Easy Web Challenge | Broken Access Control via Missing View Arguments
description: Walkthrough for the baby todo or not todo challenge from Hack The Box. An easy web challenge where the /list/all/ route takes no view arguments, bypassing the verify_integrity() authorization decorator and exposing every user's todos, including the one holding the flag.
author: dua2z3rr
date: 2026-12-18 1:00:00
categories:
  - HackTheBox
  - Challenges
tags:
  - web
---

## Challenge Overview

I'm so done with these bloody HR solutions coming from those bloody HR specialists, I don't need anyone monitoring my thoughts, or do I... ?

---

## Solution

For this challenge we're given the source code, although it would have been doable without it via fuzzing.

By looking at the routes file in the source code, we can get a clear picture of how the code works. This is a multi-user todo-list app.

```python
# TODO: There are not view arguments involved, I hope this doesn't break
# the authentication control on the verify_integrity() decorator
@api.route('/list/all/')
def list_all():
	return jsonify(todo.get_all())

@api.route('/list/<assignee>/')
def list_tasks(assignee):
	return jsonify(todo.get_by_user(assignee))

@api.route('/add/', methods=['POST'])
def add():
	todo.add(g.name, g.user)
	return {'success': f'Successfuly added {g.name} by user {g.user}'}

@api.route('/rename/<int:todo_id>/<new_name>/')
def rename_task(todo_id, new_name):
	g.selected.rename(new_name)
	return {'success': f'Successfuly edited {todo_id} to {new_name}'}

@api.route('/delete/<int:todo_id>/', methods=['DELETE'])
def delete(todo_id):
	g.selected.delete()
	return {'success': f'Successfuly deleted {todo_id}'}

@api.route('/complete/<int:todo_id>/')
def complete(todo_id):
	g.selected.complete()
	return {'success': f'Successfuly completed {todo_id}'}

@api.route('/assign/<int:todo_id>/<new_assignee>/')
def assign(todo_id, new_assignee):
	g.selected.reassign(new_assignee)
	return {'success': f'Successfuly reassigned {todo_id} to {new_assignee}'}
```

By making a request to the `/list/all` endpoint with our own secret set by the application, we can see all the todos of every user, including the flag. This happens because the `verify_integrity()` does not apply since there are no view arguments.

![get flag](assets/img/baby_todo_or_not_todo/get_flag.png)

**Flag obtained.**
