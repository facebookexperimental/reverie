- reverie-linuxemu: FICLONE on real files reaches the kernel, so guests get its
  reflink or its own errno instead of ENOTTY; synthetic files give EXDEV.
