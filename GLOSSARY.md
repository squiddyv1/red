# Artex

Artex is an AI-agent-driven security testing platform: operators create Tasks, agents explore targets and report Findings, and operators triage and retest them.

## Language

### Work units

**Task**:
The unit of security-testing work an operator creates: a description, an Objective, a Task Scope and the agents' run state.
_Avoid_: Engagement, operation

**Objective**:
The operator's free-text statement of what a Task should achieve.
_Avoid_: Task goal, brief

**Exploration Graph**:
A Task's reasoning state: the Goals, Intents, Facts, Hints, Finding Nodes and Digests the agents have produced, and the relations between them.
_Avoid_: Blackboard, reasoning graph

**Goal**:
One independently provable objective decomposed from a Task's Objective, recorded in its Exploration Graph.
_Avoid_: Sub-goal

**Intent**:
An exploration direction proposed by the planner and dispatched to a worker.
_Avoid_: Work, direction, route, play

**Intent Run**:
One worker's execution of a single Intent.
_Avoid_: Work, worker session

**Fact**:
A worker's conclusion (positive or negative) recorded in the Exploration Graph, tied to the Intent that produced it.

**Run Artifact**:
A file an Intent Run leaves in its work directory as raw evidence behind its Facts.
_Avoid_: Intermediate artifact, cmd-output, loot

**Repeat Probe**:
A probe of an Asset that another Intent Run in the same Task has already made.
_Avoid_: Duplicate command, redundant recon

**Hint**:
A steer from the operator or main agent to the planner, recorded in the Exploration Graph.

**Digest**:
A node that losslessly folds inactive parts of the Exploration Graph into one summary.
_Avoid_: Fold, compression node

### Findings

**Finding**:
A confirmed security weakness, recorded as a standalone record that outlives its Task.
_Avoid_: Vulnerability, vuln, issue

**Finding Node**:
A Finding's place in the Exploration Graph of the Task that discovered it.
_Avoid_: Finding (when the node is meant)

**Retest**:
An operator-started re-verification of one Finding, ending in a verdict.

### Assets and scope

**Company**:
An owner to which Assets and Tasks are attributed.
_Avoid_: Organization, tenant, client

**Asset**:
One entry in the shared inventory of things under test: a root domain, subdomain, IP, service, app or endpoint.
_Avoid_: Target, site

**Company Scope**:
The rules that decide which Assets belong to a Company.
_Avoid_: Asset scope

**Task Scope**:
The Assets a Task is authorised to test, which also form the denominator of its coverage.
_Avoid_: Scope (unqualified)

### Governance

**Tool Approval Rule**:
A rule that decides whether an agent's tool call is allowed, denied, or held for an operator's Approval.
_Avoid_: Intercept rule (unqualified)

**Approval**:
An operator's decision on one tool call held by a Tool Approval Rule.

**Asset Block Rule**:
A global rule that keeps agents away from matching Assets in every Task.
_Avoid_: Asset intercept rule

**Task Asset Rule**:
A rule that allows or blocks matching Assets within a single Task.
_Avoid_: Task intercept rule

**Constraint**:
Free-text guidance on what operations a Task's agents may perform; advisory, not enforced.
_Avoid_: Rule

**Admission**:
The decision whether a Task may start running now or must wait in the queue.
_Avoid_: Concurrency slot

**Lesson Admission Gate**:
The requirement that a Lesson carries a cue, an action and evidence before it is stored.
_Avoid_: Admission (for lessons)

### Conversations and sessions

**Session**:
A resumable LLM context, always named by its kind: Agent Session, Retest Session or Side-Question Session.
_Avoid_: Session (unqualified)

**Conversation**:
An operator's chat with an agent.
_Avoid_: Chat session

**Side Question**:
A question an operator asks about a Conversation or Task without interrupting the agents working on it.

**Context Summary**:
The condensed context a Side Question is answered from.
_Avoid_: Digest

### Delivery and learning

**Notification Batch**:
A delivery mode that groups notification events and sends them together on a schedule.
_Avoid_: Digest

**Lesson**:
A rule learned from closed Tasks, backed by evidence, that guides future Tasks.
_Avoid_: Memory, experience
