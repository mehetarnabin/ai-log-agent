<?php
// Forced error to test AI Log Agent PHP support

function calculate_bonus($salary)
{
    echo "Calculating bonus for {$salary}...\n";
    // Intentional DivisionByZeroError
    return $salary / 0;
}

echo "Starting payroll process...\n";
calculate_bonus(50000);
