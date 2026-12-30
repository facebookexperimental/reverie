- reverie-kvm: an injection now finishes whatever an earlier dropped call
  left behind before its own call runs.
  - A dropped fork is carried out first, so the child is copied before the
    Tool's next call can write memory or close a file. A dropped exec or exit
    ends the callback instead, and the next call never runs; before this, a
    Tool could drop an exit, inject a `write`, and get it. Completion takes
    a staged action only under the key of the call that staged it.
    A fork or exec dropped where it waited can't be carried out, so the next
    injection ends the run by name rather than losing it, and a vfork dropped
    while it waited for its child stops waiting.
    An exec dropped inside the commit hook runs that hook again on the next
    injection, so a Tool can see it twice for one exec.
