# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Stand-alone conversations with an ARTEX agent. A conversation has its own target gate; one without it may reach
any host, so creating or switching one that way is a guardrail change."""

from ..gate import ident, read, weaken, write
from .system import key
from .tasks import MAX_TEXT, text


def conversations(client=None):
    r = read(lambda c: c.call('GET', ['conversations']), client)
    return [x for x in r.get('conversations') or [] if isinstance(x, dict)]


def messages(conv_id, since=0, client=None):
    r = read(lambda c: c.call('GET', ['conversations', ident(conv_id), 'messages'], {'since': since}), client)
    items = [x for x in r.get('items') or [] if isinstance(x, dict)]
    seqs = [x['seq'] for x in items if isinstance(x.get('seq'), int)]
    return items, max([since, *seqs])


def create(actor, agent_key, title, gate, reason='', client=None):
    body = {'agent_key': key(agent_key), 'title': text(title, 'the title', 200, required=False),
            'target_gate': bool(gate)}
    fn = (lambda c: c.call('POST', ['conversations'], body=body))
    if not gate:
        return weaken(actor, 'conversation.create.ungated', body['agent_key'], reason, body, fn, client)
    return write(actor, 'conversation.create', body['agent_key'], body, fn, client)


def set_gate(actor, conv_id, gate, reason='', client=None):
    fn = (lambda c: c.call('PATCH', ['conversations', ident(conv_id)], body={'target_gate': bool(gate)}))
    if not gate:
        return weaken(actor, 'conversation.gate.off', ident(conv_id), reason, {}, fn, client)
    return write(actor, 'conversation.gate.on', ident(conv_id), {}, fn, client)


def rename(actor, conv_id, title, client=None):
    title = text(title, 'the title', 200)
    return write(actor, 'conversation.rename', ident(conv_id), {'title': title},
                 lambda c: c.call('PATCH', ['conversations', ident(conv_id)], body={'title': title}), client)


def send(actor, conv_id, message, client=None):
    message = text(message, 'the message', 20000, multiline=True)
    return write(actor, 'conversation.message', ident(conv_id), {'message': message[:MAX_TEXT]},
                 lambda c: c.call('POST', ['conversations', ident(conv_id), 'messages'],
                                  body={'message': message, 'attachments': []}), client)


def stop(actor, conv_id, client=None):
    return write(actor, 'conversation.stop', ident(conv_id), {},
                 lambda c: c.call('POST', ['conversations', ident(conv_id), 'stop']), client)


def delete(actor, conv_id, client=None):
    return write(actor, 'conversation.delete', ident(conv_id), {},
                 lambda c: c.call('DELETE', ['conversations', ident(conv_id)]), client)
