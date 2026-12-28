#!/usr/bin/perl
my ($l, $f) = (0, '');
while (@ARGV) { my $a = shift; if ($a eq '-L') { $l = 1 } elsif ($a eq '-c') { $f = shift } elsif ($a eq '--') { last } else { unshift @ARGV, $a; last } }
my @s;
# macOS gives another device number for /dev/fd/N than for the file itself.
if ($ARGV[0] =~ m{^/dev/fd/(\d+)$}) { open(my $h, '>>&=', $1) or exit 1; @s = stat($h) }
else { @s = $l ? stat($ARGV[0]) : lstat($ARGV[0]) }
@s or exit 1;
my %v = (u => $s[4], h => $s[3], a => sprintf('%o', $s[2] & 07777), d => $s[0], i => $s[1]);
$f =~ s/%([uhadi])/$v{$1}/g; print "$f\n";
