# The gateway is built from features it holds, not mixins it inherits

`Gateway` grew by inheriting one mixin per feature, twelve by 0.54.6. That split the file but not the code. Every mixin shares one `self`, so a feature can read and change anything on the gateway or on another mixin, and what it needs shows only as annotations at the top of its class. Their order in the class statement matters where one overrides or calls another. A feature's tests need a whole gateway (homelabia#717).

**A feature is an object the gateway holds.** `gateway.timeline_graphic` is the first. The class owns its state and its background tasks.

**It is given what it needs when it is made.** That means the chat, the scrub, the values it uses from the settings, and a callable for each thing it asks of the rest of the gateway. `TimelineGraphic` takes `holds` and `redrawn` from the charts canvas. It never takes the gateway itself: that would be the shared `self` again under another name.

**The gateway does the wiring.** `Gateway.__init__` makes the features and joins them; a feature imports another feature's module only for its types and plain functions. The session a call is about is passed in, not looked up.

**Each move changes no behaviour.** One feature moves at a time, in its own pull request. Tests may call a method at its new place, but what they assert stays the same. The order in which an approval is decided does not change, and nor does any code that guards approvals, redaction, secrets, the audit log or file permissions. Mixins and features work side by side until the last one has moved.

**Considered.** Keeping the mixins and tidying them: the shared `self` is the problem, not the size of the files. A protocol that describes the gateway to each feature: it checks the names, but still lets every feature reach everything named. An event bus: it hides which feature runs after which, and for approvals that order must be plain to read.
