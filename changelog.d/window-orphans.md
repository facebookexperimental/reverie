- reverie-window: a guest process may end before its children. They get an init
  outside the run as their parent, as natively, where the run used to end with
  "KVM execution stopped after a fatal run failure".
