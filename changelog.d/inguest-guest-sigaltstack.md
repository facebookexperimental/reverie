- reverie-inguest: a guest's `sigaltstack` is virtual and follows Linux on
  the host's Tool routes, admitted or not, where a set used to be refused with EPERM and a query in an
  admitted process always reported a disabled stack. The stack belongs to
  its thread, a delivery frame saves it as held and disarms autodisarm, and
  an edited `uc_stack` goes through Linux's validator on return instead of
  ending the process, so `DELIVERY_LOST_STATUS` is gone. A SIGALRM handler
  still can't run on that stack: `SA_ONSTACK` beside a stack that would
  actually be used is EPERM, in either order, and a watched exec doesn't
  carry the stack's flags into its successor yet, and the native entry and
  the passthrough query stay outside this.
