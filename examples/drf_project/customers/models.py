from django.db import models


class Customer(models.Model):
    name = models.CharField(max_length=200)
    email = models.EmailField()
    notes = models.TextField(blank=True)


class Feedback(models.Model):
    text = models.TextField()
