#!/usr/bin/perl
my $w = 0; my $o = shift; $w = shift if $o eq '-w'; open(my $h, '>>&=', $ARGV[0]) or exit 66;
for (0 .. $w * 20) { exit 0 if flock($h, 6); select(undef, undef, undef, 0.05) if $w } exit 1;
