# The PAM files of nix/pam with the path of `cifra`, and their last lines for NixOS.
{ lib, cifra }:
let
  read = name: builtins.replaceStrings [ "@cifra@" ] [ cifra ] (builtins.readFile ./pam/${name});
  words =
    text:
    builtins.filter (word: word != "") (
      lib.splitString " " (lib.last (lib.splitString "\n" (lib.trim text)))
    );
in
rec {
  lock = read "lock";
  passwd = read "passwd";

  # NixOS writes the stack of `passwd` itself, so it takes only the line of the helper.
  passwdRule =
    let
      line = words passwd;
    in
    {
      control = builtins.elemAt line 1;
      modulePath = builtins.elemAt line 2;
      args = lib.drop 3 line;
    };
}
