#!/bin/bash

echo flag{fake_flag_happy_lunar_new_year!!!} > /flag

chmod 444 /flag

export FLAG=not_flag
FLAG=not_flag

rm -f /flag.sh
