# sre-harness 0.55.15: commands go in one thread

- Ticket: pgmac-net/homelabia#720
- Date: 2026-12-25

## Problem

The gateway posted a line in the incident's channel for every command it ran without asking. The lines buried the conversation, and with it the approval requests that needed someone.

## Change

`plugins/sre-harness/gateway/README.md`, "How it works", step 4, describes the behaviour.

- **One command thread for each incident channel.** `Ran without asking` lines go there. Its first message is made when the first command needs it, and is pinned. Its id is kept in `conversations.json`, so a restart uses the same thread.
- **Approval requests stay in the channel**, with their buttons. A copy without buttons goes in the thread and shows the same outcome.
- **The approvers in the channel are @-mentioned** on the request: at most 5, and only when it is first posted.
- **Nothing waits for the thread.** Posts to it are sent in the background, in order, one at a time for each channel. Before, a command waited for its line to be posted.

## Choices

- **Two posts, not one broadcast reply.** Slack can show a thread reply in the channel too (`reply_broadcast`), but its page on [`thread_broadcast`](https://docs.slack.dev/reference/events/message/thread_broadcast) says the channel's side "cannot contain attachments or message buttons". The buttons are needed in the channel, so the request is posted there, and only that post can be answered.
- **Approvers, not all responders.** Every approver is a responder, and only an approver can answer.
- **No new Slack scope.** `conversations.members` works with `groups:read` and `channels:read`, which the manifest has had from the start. If it fails, nobody is mentioned.
- **Mentions are built from the site's approver ids**, checked for the shape of a Slack id. Nothing from the agent, the command or its description can mention anyone.
- **No setting to turn it off.** It is easy to add if a site wants one.

## When something fails

| What fails | What happens |
|---|---|
| A post to the thread | It is tried once more after 2 seconds. A command's line then goes in the channel; a request's copy is tried again with the outcome |
| The line, in the channel too | `status` shows it as the last problem. The audit log already has the command |
| The thread is deleted or locked | A new thread is made. If that takes no reply either, lines go in the channel until the gateway restarts |
| The gateway stops after posting the first message, before saving its id | The next command makes a new thread. The first is left empty |
| Reading the channel's members, or 5 seconds pass | The request is posted with no mention, and the members are read again after a minute |
| A stop, while the copy is being posted | The copy is posted, then marked withdrawn |

## Deviations from the plan

- The plan gave a post to the thread 10 seconds before using the channel. Nothing waits for the thread now, so that limit is gone. Cutting a post off could also have made a second thread, when Slack had accepted the first.
- The parts of `slack.py` that build an approval request moved to `slack_requests.py`, because `slack.py` had reached the limit of 1,000 lines.

## Not checked against Slack

The tests use stand-ins for Slack. A drill after the deployment should check that the mention notifies, that the copy follows the outcome, and what Slack does with a reply when an admin has deleted the thread's first message.
