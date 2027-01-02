- reverie-linuxemu: close-on-exec lives in the descriptor slot, so a
  closed descriptor can't hold that fact in the table.
